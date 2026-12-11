#!/usr/bin/env node
// Development loop with live reload, one command: `node scripts/dev.mjs`.
//
// - Postgres runs in Docker (published on localhost by docker-compose.dev.yml);
//   the compose hub and agent are stopped so the native ones can take over.
// - The hub and an agent named "dev" run natively and restart when their
//   crate (or the protocol crate) changes.
// - Protocol changes also regenerate the TypeScript types (ts-rs, via tests).
// - The web UI runs on Vite (http://localhost:5173) with hot module reload;
//   it proxies /api to the hub on :8080.
//
// Ctrl+C stops everything but Postgres. No dependency beyond Node 22.

import { spawn, spawnSync } from 'node:child_process'
import { existsSync, readdirSync, readFileSync, watch, writeFileSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const isWindows = process.platform === 'win32'
const exe = isWindows ? '.exe' : ''
/** npm is a .cmd script on Windows, which needs a shell; real executables do not. */
const needsShell = (command) => isWindows && command === 'npm'

/** Values from `.env`, overridden by the environment. */
function loadEnv() {
  const values = {}
  const file = path.join(root, '.env')
  if (existsSync(file)) {
    for (const line of readFileSync(file, 'utf8').split(/\r?\n/)) {
      const match = /^\s*([A-Z0-9_]+)\s*=\s*(.*?)\s*$/.exec(line)
      if (match) values[match[1]] = match[2].replace(/^(['"])(.*)\1$/, '$2')
    }
  }
  return { ...values, ...process.env }
}

const env = loadEnv()
const dbPort = env.HINOKO_DEV_DB_PORT || '5432'
const dbPassword = env.POSTGRES_PASSWORD || 'hinoko'
// 127.0.0.1 rather than localhost: on Windows, localhost tries IPv6 first and
// waits ~2 s per connection, as Postgres and the hub only listen on IPv4.
const databaseUrl = `postgres://hinoko:${encodeURIComponent(dbPassword)}@127.0.0.1:${dbPort}/hinoko`
const compose = ['compose', '-f', 'docker-compose.yml', '-f', 'docker-compose.dev.yml']

const COLORS = { dev: 90, db: 34, hub: 33, agent: 32, types: 35, web: 36 }
function log(tag, text) {
  for (const line of text.split(/\r?\n/)) {
    if (line.trim()) process.stdout.write(`\x1b[${COLORS[tag]}m[${tag}]\x1b[0m ${line}\n`)
  }
}

/** Runs a command to completion, streaming its output; throws on failure. */
function runOnce(tag, command, args, extraEnv = {}) {
  log('dev', `${command} ${args.join(' ')}`)
  const result = spawnSync(command, args, {
    cwd: root,
    env: { ...process.env, ...extraEnv },
    encoding: 'utf8',
    shell: needsShell(command),
  })
  if (result.stdout) log(tag, result.stdout)
  if (result.stderr) log(tag, result.stderr)
  if (result.status !== 0) throw new Error(`${command} ${args.join(' ')} failed (exit ${result.status})`)
  return result.stdout
}

/** A long-running process that can be restarted; output is prefixed with its tag. */
class Service {
  constructor(tag, command, args, extraEnv = {}) {
    Object.assign(this, { tag, command, args, extraEnv, child: null })
  }

  start() {
    const child = spawn(this.command, this.args, {
      cwd: root,
      env: { ...process.env, ...this.extraEnv },
      shell: needsShell(this.command),
      detached: !isWindows, // own process group, so the whole tree can be killed
    })
    this.child = child
    child.stdout.on('data', (d) => log(this.tag, d.toString()))
    child.stderr.on('data', (d) => log(this.tag, d.toString()))
    child.on('exit', (code, signal) => {
      if (this.child !== child || stopping) return
      log(this.tag, code === 0 ? 'done' : `exited (${signal ?? code}); waiting for a change`)
    })
  }

  stop() {
    const child = this.child
    this.child = null
    if (!child || child.exitCode !== null) return
    if (isWindows) spawnSync('taskkill', ['/pid', String(child.pid), '/t', '/f'], { stdio: 'ignore' })
    else {
      try {
        process.kill(-child.pid, 'SIGTERM')
      } catch {
        // Already gone.
      }
    }
  }

  restart() {
    log(this.tag, 'change detected, restarting')
    this.stop()
    this.start()
  }
}

let stopping = false
const services = []
function shutdown() {
  if (stopping) return
  stopping = true
  log('dev', 'stopping (Postgres keeps running)')
  for (const service of services) service.stop()
  process.exit(0)
}
process.on('SIGINT', shutdown)
process.on('SIGTERM', shutdown)

// ------------------------------------------------------------------ setup

runOnce('db', 'docker', [...compose, 'stop', 'hub', 'agent'])
runOnce('db', 'docker', [...compose, 'up', '-d', '--wait', 'db'])

if (!existsSync(path.join(root, 'web', 'node_modules'))) runOnce('web', 'npm', ['--prefix', 'web', 'ci'])

// sqlx checksums migrations byte for byte. A checkout made before .gitattributes
// existed may still hold CRLF copies, which a database migrated by the Linux
// image would reject ("previously applied but has been modified").
const migrationsDir = path.join(root, 'crates', 'hub', 'migrations')
for (const name of readdirSync(migrationsDir)) {
  const file = path.join(migrationsDir, name)
  const text = readFileSync(file, 'utf8')
  if (text.includes('\r\n')) {
    writeFileSync(file, text.replaceAll('\r\n', '\n'))
    log('dev', `converted ${name} to LF line endings`)
  }
}

// One build first, so the hub and the agent do not fight over cargo's lock.
runOnce('hub', 'cargo', ['build', '-p', 'hinoko-hub', '-p', 'hinoko-agent'])

// A fresh token for the native agent at each start: nothing to keep in sync.
const hubBin = path.join(root, 'target', 'debug', `hinoko-hub${exe}`)
const tokenEnv = { DATABASE_URL: databaseUrl, RUST_LOG: 'warn' }
let tokenOutput
try {
  tokenOutput = runOnce('hub', hubBin, ['token', 'create', 'dev'], tokenEnv)
} catch {
  tokenOutput = runOnce('hub', hubBin, ['token', 'rotate', 'dev'], tokenEnv)
}
const token = /hk_[0-9a-f]{64}/.exec(tokenOutput)?.[0]
if (!token) throw new Error('no token in the hub output')

// --------------------------------------------------------------- services

const hub = new Service('hub', 'cargo', ['run', '-q', '-p', 'hinoko-hub'], {
  DATABASE_URL: databaseUrl,
  RUST_LOG: env.RUST_LOG || 'info',
})
const agent = new Service('agent', 'cargo', ['run', '-q', '-p', 'hinoko-agent'], {
  HINOKO_HUB_URL: 'ws://127.0.0.1:8080/api/agent',
  HINOKO_AGENT_TOKEN: token,
  HINOKO_SERVER_NAME: 'dev',
  RUST_LOG: env.RUST_LOG || 'info',
})
const types = new Service('types', 'cargo', ['test', '-q', '-p', 'hinoko-protocol'])
const web = new Service('web', 'npm', ['--prefix', 'web', 'run', 'dev', '--', '--port', '5173'])
services.push(hub, agent, types, web)
hub.start()
agent.start()
web.start()

// ------------------------------------------------------------------ watch

const RUST_FILE = /\.(rs|toml|sql)$/
const pending = new Set()
let timer
watch(path.join(root, 'crates'), { recursive: true }, (_event, file) => {
  if (!file || !RUST_FILE.test(file)) return
  const crate = file.split(/[\\/]/)[0]
  if (crate === 'hub') pending.add(hub)
  else if (crate === 'agent') pending.add(agent)
  else if (crate === 'protocol') [hub, agent, types].forEach((s) => pending.add(s))
  else return
  clearTimeout(timer)
  timer = setTimeout(() => {
    for (const service of pending) service.restart()
    pending.clear()
  }, 300)
})

log('dev', 'ready: UI at the [web] Local URL (http://localhost:5173 unless taken), API on :8080. Ctrl+C to stop')
