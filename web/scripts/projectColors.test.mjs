import assert from 'node:assert/strict'
import { test } from 'node:test'
import { OTHER_COLOR, SYSTEM_COLOR, colorsOf, groupColors } from '../src/lib/projectColors.ts'

/** Ids like a server's projects', the same on every run. */
const ids = (count, seed = 1) =>
  Array.from({ length: count }, (_, i) => {
    const hex = ((seed * 2654435761 + i * 40503) >>> 0).toString(16).padStart(8, '0')
    return `${hex}-${(i * 7919).toString(16).padStart(4, '0')}-4000-8000-${hex}${hex.slice(0, 4)}`
  })

test('gives the series of a chart different colours', () => {
  // Both prefer the same slot.
  const [web, worker] = colorsOf(['shop-web-1', 'shop-worker-1'])
  assert.notEqual(web, worker)
  for (let seed = 1; seed <= 200; seed++) {
    for (const count of [2, 3, 5, 8, 12]) {
      assert.equal(new Set(colorsOf(ids(count, seed))).size, count, `${count} keys, seed ${seed}`)
    }
  }
})

test('keeps a key colour whatever the order of the answer', () => {
  const keys = ids(8)
  const colors = new Map(keys.map((key, i) => [key, colorsOf(keys)[i]]))
  const reversed = [...keys].reverse()
  assert.deepEqual(
    colorsOf(reversed),
    reversed.map((key) => colors.get(key)),
  )
})

test('leaves the colours of the keys sorted before a newcomer as they were', () => {
  const keys = ids(6).sort()
  const before = colorsOf(keys)
  assert.deepEqual(colorsOf([...keys, '~last']).slice(0, keys.length), before)
})

test('repeats colours only past the palette', () => {
  const colors = colorsOf(ids(24))
  const uses = new Map()
  for (const color of colors) uses.set(color, (uses.get(color) ?? 0) + 1)
  assert.equal(uses.size, 12)
  assert.ok([...uses.values()].every((n) => n === 2))
})

test('colours the projects apart from the other containers and the system', () => {
  const [a, b] = ids(2)
  const groups = [
    { kind: 'project', id: a, name: 'shop' },
    { kind: 'project', id: b, name: 'blog' },
    { kind: 'other' },
    { kind: 'system' },
  ]
  const colors = groupColors(groups)
  assert.deepEqual(colors.slice(0, 2), colorsOf([a, b]))
  assert.deepEqual(colors.slice(2), [OTHER_COLOR, SYSTEM_COLOR])
  assert.deepEqual(groupColors([]), [])
})
