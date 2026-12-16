import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { request } from './auth'
import type { DismissalRequest, ScanReminderUpdate, ScanRequest, ServerVulnerabilities, VulnerabilityOverview } from './types'

export const vulnerabilitiesKey = ['vulnerabilities'] as const

/** The id of a server's section on the Vulnerabilities page, which the **Scan overdue** alert links to. */
export const serverAnchor = (serverId: string) => `server-${serverId}`

/** Every server's last scan and the feeds' freshness; asked again on `vulnerabilities_changed` (`useLiveUpdates`). */
export function useVulnerabilities() {
  return useQuery({
    queryKey: vulnerabilitiesKey,
    queryFn: () => request<VulnerabilityOverview>('/api/vulnerabilities'),
  })
}

/** Puts the server the hub answered in the overview. */
function useKeepServer() {
  const queryClient = useQueryClient()
  return (server: ServerVulnerabilities) =>
    queryClient.setQueryData<VulnerabilityOverview>(vulnerabilitiesKey, (overview) =>
      overview ? { ...overview, servers: overview.servers.map((s) => (s.server_id === server.server_id ? server : s)) } : overview,
    )
}

/** Has a server's agent scan now, in a temporary scanner when `oneOff` and none runs; answers that server, then scanning. */
export function useScanVulnerabilities() {
  const queryClient = useQueryClient()
  const keep = useKeepServer()
  return useMutation({
    mutationFn: ({ serverId, oneOff = false }: { serverId: string; oneOff?: boolean }) =>
      request<ServerVulnerabilities>('/api/vulnerabilities/scan', {
        method: 'POST',
        body: JSON.stringify({ server_id: serverId, one_off: oneOff } satisfies ScanRequest),
      }),
    onSuccess: keep,
    // The scanner may be gone or the agent too old: the page shows it as the hub sees it.
    onError: () => void queryClient.invalidateQueries({ queryKey: vulnerabilitiesKey }),
  })
}

/** Turns the **Scan overdue** alert on or off for a server; answers that server. */
export function useSetScanReminder(serverId: string) {
  const keep = useKeepServer()
  return useMutation({
    mutationFn: (enabled: boolean) =>
      request<ServerVulnerabilities>('/api/vulnerabilities/reminder', {
        method: 'PUT',
        body: JSON.stringify({ server_id: serverId, enabled } satisfies ScanReminderUpdate),
      }),
    onSuccess: keep,
  })
}

/** Marks a vulnerability of a package as needing no action, at a location or everywhere; replaces the mark already there. */
export function useDismissVulnerability() {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (dismissal: DismissalRequest) =>
      request<void>('/api/vulnerabilities/dismissals', { method: 'POST', body: JSON.stringify(dismissal) }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: vulnerabilitiesKey }),
  })
}

/** Removes a mark: its findings show and alert again. */
export function useReopenVulnerability() {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (dismissalId: string) => request<void>(`/api/vulnerabilities/dismissals/${dismissalId}`, { method: 'DELETE' }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: vulnerabilitiesKey }),
  })
}
