import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { request } from './auth'
import type { ServerVulnerabilities, VulnerabilityOverview } from './types'

export const vulnerabilitiesKey = ['vulnerabilities'] as const

/** Every server's last scan and the feeds' freshness; asked again on `vulnerabilities_changed` (`useLiveUpdates`). */
export function useVulnerabilities() {
  return useQuery({
    queryKey: vulnerabilitiesKey,
    queryFn: () => request<VulnerabilityOverview>('/api/vulnerabilities'),
  })
}

/** Has a server's agent scan now; answers that server, its scanner then busy. */
export function useScanVulnerabilities() {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (serverId: string) =>
      request<ServerVulnerabilities>('/api/vulnerabilities/scan', { method: 'POST', body: JSON.stringify({ server_id: serverId }) }),
    onSuccess: (server) =>
      queryClient.setQueryData<VulnerabilityOverview>(vulnerabilitiesKey, (overview) =>
        overview ? { ...overview, servers: overview.servers.map((s) => (s.server_id === server.server_id ? server : s)) } : overview,
      ),
    // The scanner may be gone or the agent too old: the page shows it as the hub sees it.
    onError: () => void queryClient.invalidateQueries({ queryKey: vulnerabilitiesKey }),
  })
}
