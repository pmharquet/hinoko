import { type Query, useQuery, useQueryClient } from '@tanstack/react-query'
import { useEffect, useSyncExternalStore } from 'react'
import { type LiveStatus, WatchedServers } from '../lib/live'
import { activityRecorded } from './activity'
import { authKey, HttpError } from './auth'
import { backupProgressed, removeBackup, upsertBackup, upsertSchedule } from './backups'
import { containersChanged } from './containers'
import { appendDeploymentLog, deploymentLogKey, upsertDeployment } from './deployments'
import { domainsKey, upsertDomain } from './domains'
import { projectsKey } from './projects'
import { proxyKey } from './proxy'
import type { DeploymentLog, DomainSummary, LiveCommand, LiveEvent, MetricPoint, MetricRange, ProjectSummary, ProxyOverview, ServerSummary } from './types'

async function getJson<T>(path: string): Promise<T> {
  const res = await fetch(path, { headers: { Accept: 'application/json' } })
  if (!res.ok) throw new HttpError(`${path}: HTTP ${res.status}`, res.status)
  return (await res.json()) as T
}

export const serversKey = ['servers'] as const

/** Every server; kept up to date by the live event stream (`useLiveUpdates`). */
export function useServers() {
  const queryClient = useQueryClient()
  return useQuery({
    queryKey: serversKey,
    queryFn: async () => {
      try {
        return await getJson<ServerSummary[]>('/api/servers')
      } catch (err) {
        // Session expired: back to the login form.
        if (err instanceof HttpError && err.status === 401) void queryClient.invalidateQueries({ queryKey: authKey })
        throw err
      }
    },
  })
}

export function useMetrics(server: ServerSummary | undefined, range: MetricRange, buckets: number) {
  return useQuery({
    queryKey: ['metrics', server?.id, range, buckets],
    enabled: server !== undefined,
    queryFn: () => getJson<MetricPoint[]>(`/api/servers/${server!.id}/metrics?range=${range}&buckets=${buckets}`),
    refetchInterval: 60_000,
    placeholderData: (previous) => previous,
  })
}

const watched = new WatchedServers()
/** What a new connection watches. */
const WATCH_NONE = JSON.stringify({ type: 'watch_metrics', server_ids: [] } satisfies LiveCommand)

/** Has the live stream carry the server's metrics while the calling component is on screen. */
export function useLiveMetrics(serverId: string) {
  useEffect(() => watched.add(serverId), [serverId])
}

let liveStatus: LiveStatus = { open: false }
const liveListeners = new Set<() => void>()

function setLiveStatus(status: LiveStatus) {
  liveStatus = status
  liveListeners.forEach((listener) => listener())
}

/** Whether the live stream is open, and when it dropped. */
export function useLiveStatus() {
  return useSyncExternalStore(
    (listener) => {
      liveListeners.add(listener)
      return () => liveListeners.delete(listener)
    },
    () => liveStatus,
  )
}

/** The caches live events keep up to date, by the first part of their key. */
const LIVE_ROOTS = new Set<unknown>(['servers', 'domains', 'containers', 'deployments', 'activity', 'backups', 'proxy'])

/** Whether live events keep the query's data up to date: of a project, only its deployments, not its commits or refs. */
const isLive = ({ queryKey: [root, , part] }: Query) =>
  root === 'projects' ? part === undefined || part === 'deployments' : LIVE_ROOTS.has(root)

/** Keeps the caches in sync with the hub's live event stream, which replaces polling them. */
export function useLiveUpdates(enabled: boolean) {
  const queryClient = useQueryClient()

  useEffect(() => {
    if (!enabled) return
    let socket: WebSocket | undefined
    let retry: number | undefined
    let delay = 1_000
    let stopped = false
    let opened = false
    /** The last command sent on the socket. */
    let sent = WATCH_NONE
    let sending = false

    const sendWatched = () => {
      sending = false
      if (socket?.readyState !== WebSocket.OPEN) return
      const command = JSON.stringify(watched.command())
      if (command === sent) return
      sent = command
      socket.send(command)
    }
    // A page change unmounts some views and mounts others at once: one command for both.
    const unwatch = watched.subscribe(() => {
      if (sending) return
      sending = true
      queueMicrotask(sendWatched)
    })

    const connect = () => {
      const scheme = location.protocol === 'https:' ? 'wss' : 'ws'
      socket = new WebSocket(`${scheme}://${location.host}/api/live`)
      sent = WATCH_NONE
      socket.onopen = () => {
        delay = 1_000
        setLiveStatus({ open: true })
        sendWatched()
        // Back after a gap: what changed meanwhile was missed.
        if (opened) void queryClient.invalidateQueries({ predicate: isLive })
        opened = true
      }
      socket.onmessage = (message) => {
        const event = JSON.parse(message.data as string) as LiveEvent
        if (event.type === 'metrics') {
          queryClient.setQueryData<ServerSummary[]>(serversKey, (servers) =>
            servers?.map((s) =>
              s.id === event.server_id ? { ...s, online: true, last_seen: event.sample.ts, latest: event.sample } : s,
            ),
          )
        } else if (event.type === 'project_updated') {
          const { project } = event
          queryClient.setQueryData<ProjectSummary[]>(projectsKey, (projects) =>
            projects?.some((p) => p.id === project.id)
              ? projects.map((p) => (p.id === project.id ? project : p))
              : projects && [...projects, project],
          )
        } else if (event.type === 'deployment_updated') {
          upsertDeployment(queryClient, event.deployment)
        } else if (event.type === 'deployment_log') {
          // Only logs already loaded grow; others are read whole when opened.
          queryClient.setQueryData<DeploymentLog>(deploymentLogKey(event.deployment_id), (log) => log && appendDeploymentLog(log, event.text, event.truncated))
        } else if (event.type === 'domain_updated') {
          upsertDomain(queryClient, event.domain)
        } else if (event.type === 'domain_removed') {
          queryClient.setQueryData<DomainSummary[]>(domainsKey, (domains) => domains?.filter((d) => d.id !== event.domain_id))
        } else if (event.type === 'project_removed') {
          queryClient.setQueryData<DomainSummary[]>(domainsKey, (domains) => domains?.filter((d) => d.project_id !== event.project_id))
          queryClient.setQueryData<ProjectSummary[]>(projectsKey, (projects) => projects?.filter((p) => p.id !== event.project_id))
        } else if (event.type === 'server_removed') {
          queryClient.setQueryData<ServerSummary[]>(serversKey, (servers) => servers?.filter((s) => s.id !== event.server_id))
          queryClient.setQueryData<ProjectSummary[]>(projectsKey, (projects) => projects?.filter((p) => p.server_id !== event.server_id))
          void queryClient.invalidateQueries({ queryKey: domainsKey })
        } else if (event.type === 'activity') {
          activityRecorded(queryClient)
        } else if (event.type === 'backup_updated') {
          upsertBackup(queryClient, event.backup)
        } else if (event.type === 'backup_removed') {
          removeBackup(queryClient, event.backup_id)
        } else if (event.type === 'backup_progress') {
          backupProgressed(queryClient, event.backup_id, { step: event.step, done: event.done, total: event.total })
        } else if (event.type === 'backup_schedule_updated') {
          upsertSchedule(queryClient, event.schedule)
        } else if (event.type === 'proxy_updated') {
          queryClient.setQueryData<ProxyOverview>(proxyKey(event.proxy.server_id), event.proxy)
        } else if (event.type === 'containers_changed') {
          containersChanged(queryClient, event.server_id)
        } else if (event.type === 'servers_changed') {
          // Renamed, pending added or cancelled, tunnel up or down: the servers and the pending ones are asked again.
          void queryClient.invalidateQueries({ queryKey: serversKey })
        } else {
          // Its agent is back: its containers may have changed while it was away.
          if (event.type === 'server_online') containersChanged(queryClient, event.server.id)
          // A server came online: maybe a pending one, connecting for the first time.
          void queryClient.invalidateQueries({ queryKey: serversKey })
        }
      }
      socket.onclose = () => {
        if (stopped) return
        if (liveStatus.open) setLiveStatus({ open: false, droppedAt: new Date().toISOString() })
        // The hub ends the stream of a session that is gone: asking the servers again tells (401), and leads to the
        // login form.
        void queryClient.refetchQueries({ queryKey: serversKey, exact: true })
        retry = window.setTimeout(connect, delay)
        delay = Math.min(delay * 2, 30_000)
      }
    }

    connect()
    return () => {
      stopped = true
      unwatch()
      window.clearTimeout(retry)
      socket?.close()
      setLiveStatus({ open: false })
    }
  }, [enabled, queryClient])
}
