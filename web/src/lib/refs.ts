import type { ProjectSummary } from '../api/types'

/** Same rules as `hinoko_protocol::refs`: `*` is any run of characters, `?` exactly one. */
export function matches(pattern: string, name: string): boolean {
  const escaped = pattern.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.')
  return new RegExp(`^${escaped}$`, 'su').test(name)
}

/** A release, not a pre-release: no `-suffix` after the version. */
export function isStable(tag: string): boolean {
  const start = tag.search(/\d/)
  return !(start < 0 ? tag : tag.slice(start)).includes('-')
}

export type Update = { kind: 'commits'; count: number } | { kind: 'release'; tag: string }

/** What the project is behind on, as of its agent's last fetch. */
export function updateOf(project: ProjectSummary): Update | null {
  const repo = project.repo
  if (!repo) return null
  if (project.track.kind === 'release') return repo.latest ? { kind: 'release', tag: repo.latest } : null
  return repo.behind ? { kind: 'commits', count: repo.behind } : null
}
