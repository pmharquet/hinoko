import { useQuery } from '@tanstack/react-query'
import { request } from './auth'
import type { ServerResources } from './types'

/** What the server's charts don't show: its disk report and forecast, and its out-of-memory kills. */
export function useServerResources(serverId: string) {
  return useQuery({
    queryKey: ['server-resources', serverId],
    queryFn: () => request<ServerResources>(`/api/servers/${serverId}/resources`),
    refetchInterval: 60_000,
    placeholderData: (previous) => previous,
  })
}
