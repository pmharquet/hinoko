import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { test } from 'node:test'
import { failure } from '../src/lib/failure.ts'

const en = JSON.parse(readFileSync(new URL('../src/locales/en.json', import.meta.url), 'utf8'))

/** An answer of the hub, like `HttpError`: its error code as the message. */
function answer(code, status, detail) {
  return Object.assign(new Error(code), { status, detail })
}

test('a code the UI knows gets its message, and the hub’s detail goes to the details', () => {
  assert.deepEqual(failure(answer('server_offline', 409), en.errors), { code: 'server_offline', detail: '', details: undefined })
  const docker = failure(answer('docker_failed', 502, 'port is already allocated'), en.errors)
  assert.deepEqual(docker, { code: 'docker_failed', detail: 'port is already allocated', details: 'port is already allocated' })
  assert.doesNotMatch(en.errors.docker_failed, /\{\{detail\}\}/)
})

test('anything else gets the generic message, its own words in the details only', () => {
  assert.deepEqual(failure(answer('HTTP 502', 502), en.errors), { code: 'generic', detail: '', details: 'HTTP 502' })
  assert.deepEqual(failure(new TypeError('Failed to fetch'), en.errors), { code: 'generic', detail: '', details: 'Failed to fetch' })
  assert.deepEqual(failure('boom', en.errors), { code: 'generic', detail: '', details: 'boom' })
  // Not an answer of the hub: a message that happens to be a code is not one.
  assert.equal(failure(new Error('timeout'), en.errors).code, 'generic')
  assert.equal(en.errors.generic, 'The request failed. Try again.')
  for (const locale of ['en', 'fr', 'zh-CN', 'pt-BR', 'es', 'de', 'ja']) {
    const messages = JSON.parse(readFileSync(new URL(`../src/locales/${locale}.json`, import.meta.url), 'utf8'))
    assert.doesNotMatch(messages.errors.generic, /\{\{/, locale)
  }
})

test('every code the hub sends for databases, workspaces and AI has a message', () => {
  const root = new URL('../../crates/hub/src/', import.meta.url)
  const files = []
  const walk = (dir) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const path = new URL(entry.name + (entry.isDirectory() ? '/' : ''), dir)
      if (entry.isDirectory()) walk(path)
      else if (entry.name.endsWith('.rs') && !/tests?\.rs$/.test(entry.name)) files.push(path)
    }
  }
  walk(new URL('workspaces/', root))
  walk(new URL('ai/', root))
  files.push(new URL('projects/databases.rs', root))
  const sent = new Set()
  for (const file of files) {
    const text = readFileSync(file, 'utf8').split('#[cfg(test)]')[0]
    for (const m of text.matchAll(/StatusCode::[A-Z_]+,\s*"([a-z][a-z_]+)"|\binvalid\("([a-z][a-z_]+)"\)/g)) sent.add(m[1] ?? m[2])
  }
  assert.ok(sent.has('workspace_creating') && sent.has('database_stopped'), 'the scan finds the codes')
  assert.deepEqual([...sent].filter((code) => !Object.hasOwn(en.errors, code)), [])
})
