import type { ContainerInfo, DomainStatus, DomainSummary } from '../api/types'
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

/** `*.example.com`: every name one label below; checked, never opened. */
export const isWildcard = (hostname: string) => hostname.startsWith('*.')

/** A port typed by the user: none when empty, `NaN` when it is not 1 to 65535. */
export function parsePort(text: string): number | null {
  const value = text.trim()
  if (!value) return null
  return /^\d{1,5}$/.test(value) && Number(value) >= 1 && Number(value) <= 65535 ? Number(value) : Number.NaN
}

/** A server port a project's containers publish (TCP), and who publishes it. */
export interface PublishedPort {
  port: number
  containers: string[]
}

/** The TCP ports the containers publish on the server, lowest first. */
export function publishedPorts(containers: ContainerInfo[] | undefined): PublishedPort[] {
  const ports = new Map<number, string[]>()
  for (const c of containers ?? []) {
    for (const p of c.ports) {
      if (p.public === null || p.protocol !== 'tcp') continue
      const names = ports.get(p.public) ?? []
      const name = c.compose_service ?? c.name
      if (!names.includes(name)) names.push(name)
      ports.set(p.public, names)
    }
  }
  return [...ports].map(([port, containers]) => ({ port, containers })).sort((a, b) => a.port - b.port)
}
