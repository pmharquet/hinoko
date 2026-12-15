import assert from 'node:assert/strict'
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
