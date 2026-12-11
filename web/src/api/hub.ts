import { useQuery, useQueryClient } from '@tanstack/react-query'
import { useEffect } from 'react'
import { authKey, HttpError } from './auth'
import { demoMetricPoints, demoServers } from './demo'
import type { LiveEvent, MetricPoint, MetricRange, ServerSummary } from './types'

/** Servers come from the hub, or from demo data when none is reachable or registered. */
export interface ServersState {
  servers: ServerSummary[]
  demo: boolean
}

async function getJson<T>(path: string): Promise<T> {
  const res = await fetch(path, { headers: { Accept: 'application/json' } })
  if (!res.ok) throw new HttpError(`${path}: HTTP ${res.status}`, res.status)
  return (await res.json()) as T
}

const serversKey = ['servers'] as const

export function useServers() {
  const queryClient = useQueryClient()
  return useQuery({
    queryKey: serversKey,
    queryFn: async (): Promise<ServersState> => {
      // `?demo` in the URL forces demo data, e.g. to compare with the mock-up.
      if (new URLSearchParams(location.search).has('demo')) return { servers: demoServers(), demo: true }
      try {
        const servers = await getJson<ServerSummary[]>('/api/servers')
        if (servers.length > 0) return { servers, demo: false }
      } catch (err) {
        // Session expired: back to the login form rather than demo data.
        if (err instanceof HttpError && err.status === 401) {
          void queryClient.invalidateQueries({ queryKey: authKey })
          throw err
        }
        // Hub unreachable: fall through to demo data.
      }
      return { servers: demoServers(), demo: true }
    },
    refetchInterval: 30_000,
  })
}

export function useMetrics(server: ServerSummary | undefined, demo: boolean, range: MetricRange, buckets: number) {
  return useQuery({
    queryKey: ['metrics', server?.id, range, buckets, demo],
    enabled: server !== undefined,
    queryFn: () =>
      demo
        ? Promise.resolve(demoMetricPoints(server!, range, buckets))
        : getJson<MetricPoint[]>(`/api/servers/${server!.id}/metrics?range=${range}&buckets=${buckets}`),
    refetchInterval: demo ? false : 60_000,
    placeholderData: (previous) => previous,
  })
}

/** Keeps the servers cache in sync with the hub's live event stream. */
export function useLiveUpdates(enabled: boolean) {
  const queryClient = useQueryClient()

  useEffect(() => {
    if (!enabled) return
    let socket: WebSocket | undefined
    let retry: number | undefined
    let delay = 1_000
    let stopped = false

    const connect = () => {
      const scheme = location.protocol === 'https:' ? 'wss' : 'ws'
      socket = new WebSocket(`${scheme}://${location.host}/api/live`)
      socket.onopen = () => {
        delay = 1_000
      }
      socket.onmessage = (message) => {
        const event = JSON.parse(message.data as string) as LiveEvent
        if (event.type === 'metrics') {
          queryClient.setQueryData<ServersState>(serversKey, (state) =>
            state && {
              ...state,
              servers: state.servers.map((s) =>
                s.id === event.server_id ? { ...s, online: true, last_seen: event.sample.ts, latest: event.sample } : s,
              ),
            },
          )
        } else {
          void queryClient.invalidateQueries({ queryKey: serversKey })
        }
      }
      socket.onclose = () => {
        if (stopped) return
        retry = window.setTimeout(connect, delay)
        delay = Math.min(delay * 2, 30_000)
      }
    }

    connect()
    return () => {
      stopped = true
      window.clearTimeout(retry)
      socket?.close()
    }
  }, [enabled, queryClient])
}
