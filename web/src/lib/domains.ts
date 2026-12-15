import type { ContainerInfo, DomainContainer, DomainPort, DomainRedirect, DomainStatus, DomainSummary, ProxyOverview, ProxyPublication } from '../api/types'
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

/** A Compose service name typed by the user, as the hub accepts it: a letter or digit, then letters, digits, `.`, `_` or `-`. */
export const isServiceName = (text: string) => /^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/.test(text)

/** A Compose service of a project, and the TCP ports its containers expose. */
export interface ProjectService {
  service: string
  ports: number[]
}

/** The Compose services of the project's containers by name, each with the TCP ports it exposes, lowest first. */
export function projectServices(containers: ContainerInfo[] | undefined): ProjectService[] {
  const services = new Map<string, Set<number>>()
  for (const c of containers ?? []) {
    if (!c.compose_service) continue
    const ports = services.get(c.compose_service) ?? new Set<number>()
    for (const p of c.ports) if (p.protocol === 'tcp') ports.add(p.private)
    services.set(c.compose_service, ports)
  }
  return [...services]
    .map(([service, ports]) => ({ service, ports: [...ports].sort((a, b) => a - b) }))
    .sort((a, b) => a.service.localeCompare(b.service))
}

/** Where a domain leads, as typed: a port of the server, a service of the project and a port of its container, or the address it redirects to. */
export interface TargetDraft {
  mode: 'port' | 'container' | 'redirect'
  port: string
  service: string
  containerPort: string
  redirectTo: string
  /** 308, else 307. */
  permanent: boolean
  keepPath: boolean
}

/** The draft of what a domain leads to now; a port of the server when nothing yet. A new redirect is permanent and keeps the path. */
export function draftOf(target?: { port: number | null; container?: DomainContainer | null; redirect?: DomainRedirect | null }): TargetDraft {
  const container = target?.container
  const redirect = target?.redirect
  return {
    mode: container ? 'container' : redirect ? 'redirect' : 'port',
    port: target?.port == null ? '' : String(target.port),
    service: container?.service ?? '',
    containerPort: container ? String(container.port) : '',
    redirectTo: redirect?.to ?? '',
    permanent: redirect?.permanent ?? true,
    keepPath: redirect?.keep_path ?? true,
  }
}

/** A redirect destination typed by the user, as far as the UI can tell: a domain name or an `https://` URL, without spaces. The hub checks the rest. */
export const isRedirectDestination = (text: string) => /^\S+\.\S+$/.test(text) && (!/^[a-z][a-z0-9+.-]*:\/\//i.test(text) || /^https:\/\//i.test(text))

/** A destination that has a query or a fragment, which the path asked for can't follow. */
export const hasQuery = (text: string) => /[?#]/.test(text)

/** The target a draft sends (no port, container or redirect when it is empty); null while it is incomplete or invalid. */
export function parseTarget(draft: TargetDraft): DomainPort | null {
  if (draft.mode === 'port') {
    const port = parsePort(draft.port)
    return Number.isNaN(port) ? null : { port, container: null, redirect: null }
  }
  if (draft.mode === 'redirect') {
    const to = draft.redirectTo.trim()
    if (!isRedirectDestination(to) || (draft.keepPath && hasQuery(to))) return null
    return { port: null, container: null, redirect: { to, permanent: draft.permanent, keep_path: draft.keepPath } }
  }
  const service = draft.service.trim()
  const port = parsePort(draft.containerPort)
  if (!service && port === null) return { port: null, container: null, redirect: null }
  if (!isServiceName(service) || port === null || Number.isNaN(port)) return null
  return { port: null, container: { service, port }, redirect: null }
}

/** Whether two targets lead to the same place. */
export const sameTarget = (a: DomainPort, b: DomainPort) =>
  a.port === b.port &&
  a.container?.service === b.container?.service &&
  a.container?.port === b.container?.port &&
  a.redirect?.to === b.redirect?.to &&
  a.redirect?.permanent === b.redirect?.permanent &&
  a.redirect?.keep_path === b.redirect?.keep_path

/** A redirect's destination as the UI shows it: without `https://`, nor the `/` of a bare domain (`example.com`, `example.com/new`). */
export const redirectTarget = (to: string) => to.replace(/^https:\/\//i, '').replace(/^([^/]+)\/$/, '$1')

/** Why the server's proxy leaves out a domain its domains list says is served: its connected agent is too old for it. Only the proxy's overview knows. */
export function outdatedPublication(proxy: ProxyOverview | undefined, domain: DomainSummary): ProxyPublication | null {
  const publication = proxy?.domains.find((d) => d.domain_id === domain.id)?.publication
  return publication === 'agent_outdated' || publication === 'limits_unsupported' || publication === 'redirect_unsupported' ? publication : null
}
