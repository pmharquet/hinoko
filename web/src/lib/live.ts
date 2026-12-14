import type { LiveCommand, ServerSummary } from '../api/types'

/** Whether the live stream is open; when it is not, the moment it dropped, if it was ever open. */
export type LiveStatus = { open: true } | { open: false; droppedAt?: string }

/** The caches live events keep up to date, by the first part of their key. */
const LIVE_ROOTS = new Set<unknown>(['servers', 'domains', 'containers', 'deployments', 'activity', 'backups', 'proxy'])

/**
 * Whether live events keep the cache under this key up to date, so that it is asked again after the stream was cut.
 * Of a project, only its list entry and its deployments are, not its commits or refs. A backup's progress only lives
 * in the cache: asking again would blank it until the next report.
 */
export function isLiveKey([root, , part]: readonly unknown[]): boolean {
  if (root === 'projects') return part === undefined || part === 'deployments'
  if (root === 'backups') return part !== 'progress'
  return LIVE_ROOTS.has(root)
}

/**
 * The servers whose metrics are on screen, counted per view showing them: the live stream carries the metrics of
 * these servers only.
 */
export class WatchedServers {
  #counts = new Map<string, number>()
  #listeners = new Set<() => void>()

  /** Counts one more view showing the server, until the returned function is called. */
  add(serverId: string): () => void {
    this.#counts.set(serverId, (this.#counts.get(serverId) ?? 0) + 1)
    this.#changed()
    let removed = false
    return () => {
      if (removed) return
      removed = true
      const count = (this.#counts.get(serverId) ?? 1) - 1
      if (count > 0) this.#counts.set(serverId, count)
      else this.#counts.delete(serverId)
      this.#changed()
    }
  }

  /** The command asking the hub for the metrics of the servers shown. */
  command(): LiveCommand {
    return { type: 'watch_metrics', server_ids: [...this.#counts.keys()].sort() }
  }

  /** Calls `listener` after each change, until the returned function is called. */
  subscribe(listener: () => void): () => void {
    this.#listeners.add(listener)
    return () => this.#listeners.delete(listener)
  }

  #changed() {
    this.#listeners.forEach((listener) => listener())
  }
}

/**
 * When the UI last knew its servers' state. While the live stream is open and a server is online, that is now: every
 * change comes through the stream. Otherwise it is the latest sample or sighting of a server, or the moment the stream
 * dropped.
 */
export function lastSync(servers: ServerSummary[], live: LiveStatus, now: number): string | undefined {
  const online = servers.some((s) => s.online)
  if (online && live.open) return new Date(now).toISOString()
  const times = servers.map((s) => s.latest?.ts ?? s.last_seen)
  if (online && !live.open && live.droppedAt) times.push(live.droppedAt)
  return times.reduce<string | undefined>((latest, t) => (latest === undefined || Date.parse(t) > Date.parse(latest) ? t : latest), undefined)
}
