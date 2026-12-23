import assert from 'node:assert/strict'
import { test } from 'node:test'
import { toSlots } from '../src/lib/buckets.ts'

const MINUTE = 60_000

/** The points of the last hour of a clock that says `until`, one per slot of 5 minutes, as the hub cuts them. */
const hour = (until) => Array.from({ length: 12 }, (_, i) => ({ ts: new Date(until - (12 - i) * 5 * MINUTE).toISOString() }))

test('a server whose clock is off fills the slots of a server on time', () => {
  for (const behind of [0, 90, -90]) {
    const until = Date.now() - behind * MINUTE
    const slots = toSlots(hour(until), '1h', 12, new Date(until).toISOString())
    assert.equal(slots.filter((s) => s.point).length, 12, `${behind} minutes behind`)
    // At the times the server told.
    assert.ok(slots.every((s) => Date.parse(s.point.ts) === s.ts))
  }
})

test('a period ends now by default', () => {
  const slots = toSlots(hour(Date.now()).slice(-1), '1h', 12)
  assert.deepEqual(slots.map((s) => s.point !== null), [...Array(11).fill(false), true])
})
