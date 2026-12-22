import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { WatchedServers, isLiveKey, lastSync } from '../src/lib/live.ts'

const watching = (watched) => watched.command().server_ids

test('asks for the metrics of the servers on screen, each once, sorted', () => {
  const watched = new WatchedServers()
  assert.deepEqual(watched.command(), { type: 'watch_metrics', server_ids: [] })
  const card = watched.add('b')
  const row = watched.add('a')
  const chart = watched.add('b')
  assert.deepEqual(watching(watched), ['a', 'b'])

  // A server stays watched while a view still shows it.
  card()
  assert.deepEqual(watching(watched), ['a', 'b'])
  // Removing a view twice does not take another view's count.
  card()
  assert.deepEqual(watching(watched), ['a', 'b'])
  chart()
  row()
  assert.deepEqual(watching(watched), [])
})

test('tells its listener of each change until it unsubscribes', () => {
  const watched = new WatchedServers()
  let changes = 0
  const unsubscribe = watched.subscribe(() => changes++)
  const remove = watched.add('a')
  remove()
  assert.equal(changes, 2)
  unsubscribe()
  watched.add('a')
  assert.equal(changes, 2)
})

const server = (latest, lastSeen = '2026-12-14T08:00:00Z') => ({
  last_seen: lastSeen,
  latest: latest === undefined ? null : { ts: latest },
})

test('dates the sync by the latest sample or sighting of a server', () => {
  const servers = [server('2026-12-14T09:00:00Z'), server(undefined, '2026-12-14T09:30:00Z')]
  assert.equal(lastSync(servers), '2026-12-14T09:30:00Z')
  // Compared as times, not as text.
  assert.equal(lastSync([server('2026-12-14T09:00:00.5Z'), server('2026-12-14T09:00:00Z')]), '2026-12-14T09:00:00.5Z')
  assert.equal(lastSync([]), undefined)
})

test('asks again after a cut for what live events keep up to date', () => {
  const live = [
    ['servers'],
    ['servers', 'pending'],
    ['projects'],
    ['projects', 'p1', 'deployments'],
    ['domains'],
    ['containers', 'server', 's1'],
    ['deployments', 'd1', 'log'],
    ['deployments', 'latest'],
    ['activity', 'recent', 5],
    ['backups'],
    ['backups', 'schedules'],
    ['proxy', 's1'],
    ['server-security', 's1'],
  ]
  for (const key of live) assert.equal(isLiveKey(key), true, JSON.stringify(key))
  const notLive = [
    // Only in the cache: asking again would blank it.
    ['backups', 'b1', 'progress'],
    ['projects', 'p1', 'commits', 'abc'],
    ['projects', 'p1', 'refs'],
    ['metrics', 's1', '1h', 60],
    ['auth'],
    ['me', 'sessions'],
  ]
  for (const key of notLive) assert.equal(isLiveKey(key), false, JSON.stringify(key))
})

/** The caches each live event changes (`useLiveUpdates`), by their keys. */
const CHANGED_BY = {
  metrics: [['servers']],
  server_online: [['servers'], ['servers', 'pending'], ['containers', 'server', 's1']],
  server_offline: [['servers']],
  server_removed: [['servers'], ['projects'], ['domains']],
  servers_changed: [['servers'], ['servers', 'pending']],
  project_updated: [['projects']],
  project_removed: [['projects'], ['domains']],
  deployment_updated: [['projects', 'p1', 'deployments'], ['deployments', 'latest']],
  deployment_log: [['deployments', 'd1', 'log']],
  domain_updated: [['domains']],
  domain_removed: [['domains']],
  activity: [['activity', 'recent', 5], ['activity', 'unread']],
  backup_updated: [['backups']],
  backup_removed: [['backups']],
  // Only in the cache: asking again would blank it.
  backup_progress: [],
  backup_schedule_updated: [['backups', 'schedules']],
  hub_backup_updated: [['hub-backups']],
  hub_backup_removed: [['hub-backups']],
  hub_backup_schedule_updated: [['hub-backups', 'schedule']],
  proxy_updated: [['proxy', 's1']],
  containers_changed: [['containers', 'server', 's1'], ['containers', 'project', 'p1']],
  alert_updated: [['alerts']],
  security_updated: [['server-security', 's1']],
  vulnerabilities_changed: [['vulnerabilities']],
}

test('asks again after a cut for the caches of every live event', () => {
  const events = readFileSync(new URL('../src/api/types/LiveEvent.ts', import.meta.url), 'utf8')
  const types = [...events.matchAll(/"type": "(\w+)"/g)].map(([, type]) => type)
  assert.deepEqual(Object.keys(CHANGED_BY).sort(), types.sort(), 'every live event names the caches it changes')
  for (const [event, keys] of Object.entries(CHANGED_BY)) {
    for (const key of keys) assert.equal(isLiveKey(key), true, `${event}: ${JSON.stringify(key)}`)
  }
})
