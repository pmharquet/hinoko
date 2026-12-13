import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { request } from './auth'
import type { ProxyAccessLogSetting, ProxyOverview, ProxySetting } from './types'

export const proxyKey = (serverId: string) => ['proxy', serverId] as const

/** The server's reverse proxy; kept up to date by the live event stream (`useLiveUpdates`). */
export function useProxy(serverId: string, enabled = true) {
  return useQuery({
    queryKey: proxyKey(serverId),
    queryFn: () => request<ProxyOverview>(`/api/servers/${serverId}/proxy`),
    enabled: enabled && serverId !== '',
  })
}

/** Enables or disables the server's reverse proxy; the same value again applies it again. */
export function useSetProxy(serverId: string) {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (enabled: boolean) =>
      request<ProxyOverview>(`/api/servers/${serverId}/proxy`, { method: 'PUT', body: JSON.stringify({ enabled } satisfies ProxySetting) }),
    onSuccess: (proxy) => {
      queryClient.setQueryData(proxyKey(serverId), proxy)
      // The agent's answer may have come first, as a live event: read it again.
      void queryClient.invalidateQueries({ queryKey: proxyKey(serverId) })
    },
  })
}

/** Turns the server's access log on or off: Caddy applies it live. */
export function useSetAccessLog(serverId: string) {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (enabled: boolean) =>
      request<ProxyOverview>(`/api/servers/${serverId}/proxy/access-log`, { method: 'PUT', body: JSON.stringify({ enabled } satisfies ProxyAccessLogSetting) }),
    onSuccess: (proxy) => {
      queryClient.setQueryData(proxyKey(serverId), proxy)
      void queryClient.invalidateQueries({ queryKey: proxyKey(serverId) })
    },
  })
}
