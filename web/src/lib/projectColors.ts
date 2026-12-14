import type { UsageGroupKind } from '../api/types'

/** Colours of the series of a usage chart, distinct on the dark panels. */
const PALETTE = ['#ff7a33', '#7fb2ff', '#ffd15c', '#ae82ff', '#5fd98a', '#ff6fa5', '#4fd1c5', '#e7a6ff', '#c4e46b', '#ffa95c', '#8fa8ff', '#e8c39e']

/** The other containers and the system, in muted tones below the projects. */
export const OTHER_COLOR = '#8a7f93'
export const SYSTEM_COLOR = '#4d4454'

/** A colour of its own for `key` (a project's id, a container's name): the same in every chart. */
export function colorOf(key: string): string {
  // FNV-1a: a stable spread of the keys over the palette.
  let hash = 0x811c9dc5
  for (let i = 0; i < key.length; i++) {
    hash ^= key.charCodeAt(i)
    hash = Math.imul(hash, 0x01000193)
  }
  return PALETTE[(hash >>> 0) % PALETTE.length]
}

/** A group's colour in a server's usage charts. */
export function groupColor(group: UsageGroupKind): string {
  switch (group.kind) {
    case 'project':
      return colorOf(group.id)
    case 'other':
      return OTHER_COLOR
    case 'system':
      return SYSTEM_COLOR
  }
}
