import { useQuery } from '@tanstack/react-query'
import { request } from './auth'
import type { MetricRange, ProjectUsage, ServerUsage } from './types'

/** What each project of the server uses, over `range` cut in `buckets` slots, and now. */
export function useServerUsage(serverId: string, range: MetricRange, buckets: number) {
  return useQuery({
    queryKey: ['server-usage', serverId, range, buckets],
    queryFn: () => request<ServerUsage>(`/api/servers/${serverId}/usage?range=${range}&buckets=${buckets}`),
    refetchInterval: 60_000,
    placeholderData: (previous) => previous,
  })
}

/** What each container of the project used, over `range` cut in `buckets` slots. */
export function useProjectUsage(projectId: string, range: MetricRange, buckets: number) {
  return useQuery({
    queryKey: ['project-usage', projectId, range, buckets],
    queryFn: () => request<ProjectUsage>(`/api/projects/${projectId}/usage?range=${range}&buckets=${buckets}`),
    refetchInterval: 60_000,
    placeholderData: (previous) => previous,
  })
}
