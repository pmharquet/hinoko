import { type Query, type QueryClient, useMutation, useQueries, useQuery, useQueryClient } from '@tanstack/react-query'
import { useCallback, useEffect, useRef, useState } from 'react'
import { HttpError, request } from './auth'
import { projectsKey } from './projects'
import type { ContainerAction, ContainerInfo, ContainerList, ContainerLogEvent, ContainerStats, LogLine, LogsEnd, ProjectSummary, PrunedImages, ServerSummary } from './types'
import { countByProject } from '../lib/containers'

export const serverContainersKey = (serverId: string) => ['containers', 'server', serverId] as const
export const projectContainersKey = (projectId: string) => ['containers', 'project', projectId] as const
/** Not under `containers`: a change of the lists does not ask for it again. */
export const containerStatsKey = (serverId: string) => ['container-stats', serverId] as const

/** How often what running containers use is measured while a list shows it. */
const STATS_EVERY = 5_000

/**
 * How often a list on screen is asked again when its changes do not come live (an older agent, Docker's events not
 * followed, an error): Docker changes container states by itself (crashes, restarts).
 */
const REFRESH = 10_000

/**
 * A live list waits for `containers_changed`; any other is asked again every `REFRESH`, a live one whose last refetch
 * failed too (the data kept is the last one that came).
 */
const refreshUnlessLive = (query: Query<ContainerList>) => (query.state.status === 'success' && query.state.data?.live ? false : REFRESH)

/** Least time between two refetches of a server's lists on `containers_changed`, where containers come and go all the time. */
const CHANGED_EVERY = 1_000
/** The servers whose lists were asked again less than `CHANGED_EVERY` ago: whether they changed since. */
const recent = new Map<string, boolean>()

const serverContainers = (serverId: string) => request<ContainerList>(`/api/servers/${serverId}/containers`)

/** The server's containers, stopped ones included; `docker` is false when the server has none. */
export function useServerContainers(serverId: string | undefined, enabled = true) {
  return useQuery({
    queryKey: serverContainersKey(serverId ?? ''),
    enabled: !!serverId && enabled,
    queryFn: () => serverContainers(serverId!),
    refetchInterval: refreshUnlessLive,
    retry: false,
  })
}

/** The containers Docker Compose started from the project's folder. */
export function useProjectContainers(projectId: string, enabled: boolean) {
  return useQuery({
    queryKey: projectContainersKey(projectId),
    enabled,
    queryFn: () => request<ContainerList>(`/api/projects/${projectId}/containers`),
    refetchInterval: refreshUnlessLive,
    retry: false,
  })
}

/** How many containers each project has, by project id; undefined until every online server answered. */
export function useProjectContainerCounts(projects: ProjectSummary[] | undefined, servers: ServerSummary[] | undefined, enabled: boolean) {
  const hosts = (servers ?? []).filter((s) => s.online && projects?.some((p) => p.server_id === s.id))
  return useQueries({
    queries: hosts.map((s) => ({
      queryKey: serverContainersKey(s.id),
      enabled,
      queryFn: () => serverContainers(s.id),
      retry: false,
      staleTime: REFRESH,
    })),
    combine: (results) =>
      !enabled || !projects || results.some((r) => r.isPending && r.fetchStatus !== 'idle')
        ? undefined
        : countByProject(
            projects,
            results.flatMap((r, i) => (r.data ? [{ serverId: hosts[i].id, list: r.data }] : [])),
          ),
  })
}

/**
 * The server's containers changed: every list showing them, its projects' too, is asked again, at most once per
 * `CHANGED_EVERY`. A change told meanwhile is asked for at its end.
 */
export function containersChanged(queryClient: QueryClient, serverId: string) {
  if (recent.has(serverId)) {
    recent.set(serverId, true)
    return
  }
  recent.set(serverId, false)
  window.setTimeout(() => {
    const changed = recent.get(serverId)
    recent.delete(serverId)
    if (changed) containersChanged(queryClient, serverId)
  }, CHANGED_EVERY)
  const projects = queryClient.getQueryData<ProjectSummary[]>(projectsKey)
  void queryClient.invalidateQueries({
    predicate: ({ queryKey: [kind, scope, id] }) =>
      kind === 'containers' &&
      (scope === 'server' ? id === serverId : !projects || projects.some((p) => p.id === id && p.server_id === serverId)),
  })
}

/** Puts a container's new state in every list showing it. */
function updateContainer(queryClient: QueryClient, container: ContainerInfo) {
  queryClient.setQueriesData<ContainerList>({ queryKey: ['containers'] }, (list) =>
    list && list.containers.some((c) => c.id === container.id)
      ? { ...list, containers: list.containers.map((c) => (c.id === container.id ? container : c)) }
      : list,
  )
}

/** Starts, stops or restarts a container of the server. */
export function useContainerAction(serverId: string) {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: ({ container, action }: { container: string; action: ContainerAction }) =>
      request<ContainerInfo>(`/api/servers/${serverId}/containers/${encodeURIComponent(container)}/${action}`, { method: 'POST' }),
    onSuccess: (container) => updateContainer(queryClient, container),
  })
}

/**
 * What the server's running containers use, by container id, measured again every `STATS_EVERY` while `enabled`
 * (and the page is visible). Fails with `agent_outdated` on an agent too old to measure them, and is not asked again.
 */
export function useContainerStats(serverId: string, enabled: boolean) {
  return useQuery({
    queryKey: containerStatsKey(serverId),
    enabled,
    queryFn: () => request<ContainerStats[]>(`/api/servers/${serverId}/container-stats`),
    select: (stats) => new Map(stats.map((s) => [s.id, s])),
    refetchInterval: (query) => (outdated(query.state.error) ? false : STATS_EVERY),
    retry: false,
  })
}

/** The agent is too old for what was asked: asking again changes nothing until it is updated. */
const outdated = (error: Error | null) => error instanceof HttpError && error.message === 'agent_outdated'

/** Deletes a stopped container of the server, and takes it out of every list. */
export function useDeleteContainer(serverId: string) {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (container: ContainerInfo) =>
      request<void>(`/api/servers/${serverId}/containers/${encodeURIComponent(container.name)}`, { method: 'DELETE' }),
    onSuccess: (_, gone) =>
      queryClient.setQueriesData<ContainerList>({ queryKey: ['containers'] }, (list) =>
        list && list.containers.some((c) => c.id === gone.id) ? { ...list, containers: list.containers.filter((c) => c.id !== gone.id) } : list,
      ),
  })
}

/** Deletes the server's images that no container uses; tells the space freed. */
export function usePruneImages(serverId: string) {
  return useMutation({
    mutationFn: () => request<PrunedImages>(`/api/servers/${serverId}/images/prune`, { method: 'POST' }),
  })
}

/** Restarts every container of the project. */
export function useRestartProject(projectId: string) {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: () => request<ContainerList>(`/api/projects/${projectId}/restart`, { method: 'POST' }),
    onSuccess: (list) => list.containers.forEach((c) => updateContainer(queryClient, c)),
  })
}

/** Most lines kept on screen; older ones go. */
export const MAX_LOG_LINES = 5_000
/** Lines read back when opening a log. */
const TAIL = 500

export interface LogEntry extends LogLine {
  /** Stable key, in arrival order. */
  id: number
}

/** Why a log stopped; `disconnected` when the hub itself went away. */
export type LogEnd = LogsEnd | 'disconnected'

interface LogState {
  lines: LogEntry[]
  /** Docker sends the log. */
  following: boolean
  end: LogEnd | null
  /** Lines the hub left out because the browser fell behind. */
  dropped: number
}

/**
 * A container's log, live: its last lines, then the new ones as they come. `resume` follows it again after it
 * ended (container restarted, hub back), from the last line received; `clear` empties the view.
 */
export function useContainerLogs(serverId: string, container: string) {
  const [state, setState] = useState<LogState>({ lines: [], following: false, end: null, dropped: 0 })
  const [attempt, setAttempt] = useState(0)
  const lastTs = useRef<string | null>(null)
  const nextId = useRef(0)

  useEffect(() => {
    const params = new URLSearchParams({ tail: String(TAIL) })
    if (lastTs.current) {
      // Resuming: everything written since the last line seen.
      params.set('since', lastTs.current)
      params.set('tail', String(MAX_LOG_LINES))
    }
    const scheme = location.protocol === 'https:' ? 'wss' : 'ws'
    const socket = new WebSocket(`${scheme}://${location.host}/api/servers/${serverId}/containers/${encodeURIComponent(container)}/logs?${params}`)
    let ended = false
    socket.onmessage = (message) => {
      const event = JSON.parse(message.data as string) as ContainerLogEvent
      if (event.type === 'started') {
        setState((s) => ({ ...s, following: true, end: null }))
      } else if (event.type === 'lines') {
        const fresh = event.lines.map((line) => ({ ...line, id: nextId.current++ }))
        const stamped = fresh.findLast((l) => l.ts)
        if (stamped?.ts) lastTs.current = stamped.ts
        setState((s) => {
          const lines = s.lines.concat(fresh)
          return { ...s, lines: lines.length > MAX_LOG_LINES ? lines.slice(lines.length - MAX_LOG_LINES) : lines, dropped: s.dropped + event.dropped }
        })
      } else {
        ended = true
        setState((s) => ({ ...s, following: false, end: event.reason }))
      }
    }
    socket.onclose = () => {
      if (!ended) setState((s) => ({ ...s, following: false, end: 'disconnected' }))
    }
    return () => {
      socket.onclose = null
      socket.onmessage = null
      socket.close()
    }
  }, [serverId, container, attempt])

  const resume = useCallback(() => {
    setState((s) => ({ ...s, end: null }))
    setAttempt((a) => a + 1)
  }, [])
  const clear = useCallback(() => setState((s) => ({ ...s, lines: [], dropped: 0 })), [])

  /** `connecting`: waiting for Docker, neither following nor ended. */
  return { ...state, connecting: !state.following && state.end === null, resume, clear }
}
