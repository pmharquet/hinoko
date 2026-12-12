import type { DomainStatus, DomainSummary } from '../api/types'
import type { Tone } from './tones'

const TONE: Record<DomainStatus, Tone> = {
  pending: 'veille',
  ok: 'ok',
  attention: 'attention',
  down: 'panne',
}

/** The tone of a domain's status; its label is `domainStatus.<status>`. */
export const domainTone = (status: DomainStatus): Tone => TONE[status]

const SEVERITY: Record<DomainStatus, number> = { down: 0, attention: 1, pending: 2, ok: 3 }

/** Worst first, then by name. */
export const byUrgency = (a: DomainSummary, b: DomainSummary) => SEVERITY[a.status] - SEVERITY[b.status] || a.hostname.localeCompare(b.hostname)

/** Whole days from `now` until `iso`, rounded down (negative once past). */
export const daysUntil = (iso: string, now: number) => Math.floor((Date.parse(iso) - now) / 86_400_000)
