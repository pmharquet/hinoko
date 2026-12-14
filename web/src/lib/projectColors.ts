import type { UsageGroupKind } from '../api/types'

/** Colours of the series of a usage chart, distinct on the dark panels. */
const PALETTE = ['#ff7a33', '#7fb2ff', '#ffd15c', '#ae82ff', '#5fd98a', '#ff6fa5', '#4fd1c5', '#e7a6ff', '#c4e46b', '#ffa95c', '#8fa8ff', '#e8c39e']

/** The other containers and the system, in muted tones below the projects. */
export const OTHER_COLOR = '#8a7f93'
export const SYSTEM_COLOR = '#4d4454'

/** The slot of the palette `key` prefers: a stable spread of the keys (FNV-1a). */
function slotOf(key: string): number {
  let hash = 0x811c9dc5
  for (let i = 0; i < key.length; i++) {
    hash ^= key.charCodeAt(i)
    hash = Math.imul(hash, 0x01000193)
  }
  return (hash >>> 0) % PALETTE.length
}

/**
 * The colours of the series of one chart, keyed by distinct `keys` (projects' ids, containers' names), in their order.
 * Taken in the keys' sorted order, each gets the slot it prefers, else the next free one: the series of a chart differ
 * (up to the palette's size, then colours repeat), and a key keeps its colour whatever the order of the answer.
 */
export function colorsOf(keys: readonly string[]): string[] {
  const colors: string[] = Array.from(keys, () => PALETTE[0])
  const order = keys.map((_, i) => i).sort((a, b) => (keys[a] < keys[b] ? -1 : keys[a] > keys[b] ? 1 : 0))
  let taken = new Set<number>()
  for (const i of order) {
    if (taken.size === PALETTE.length) taken = new Set()
    let slot = slotOf(keys[i])
    while (taken.has(slot)) slot = (slot + 1) % PALETTE.length
    taken.add(slot)
    colors[i] = PALETTE[slot]
  }
  return colors
}

/** The colours of a server's usage groups, in their order: its projects' from `colorsOf`, then the muted ones. */
export function groupColors(groups: readonly UsageGroupKind[]): string[] {
  const projects = colorsOf(groups.flatMap((group) => (group.kind === 'project' ? [group.id] : [])))
  let next = 0
  return groups.map((group) => {
    switch (group.kind) {
      case 'project':
        return projects[next++]
      case 'other':
        return OTHER_COLOR
      case 'system':
        return SYSTEM_COLOR
    }
  })
}
