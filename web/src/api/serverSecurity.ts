import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { request } from './auth'
import type { SecurityCheck, ServerSecurity } from './types'

export const serverSecurityKey = (serverId: string) => ['server-security', serverId] as const

/** The anchor of the checklist on the server page, which the server's card links to. */
export const SECURITY_ANCHOR = 'securite'

/** The server's security checklist; kept up to date by the live event stream (`useLiveUpdates`). */
export function useServerSecurity(serverId: string) {
  return useQuery({
    queryKey: serverSecurityKey(serverId),
    queryFn: () => request<ServerSecurity>(`/api/servers/${serverId}/security`),
    enabled: serverId !== '',
  })
}

/** Has the server's agent check now; answers the new checklist. */
export function useCheckSecurity(serverId: string) {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: () => request<ServerSecurity>(`/api/servers/${serverId}/security`, { method: 'POST' }),
    onSuccess: (security) => queryClient.setQueryData(serverSecurityKey(serverId), security),
  })
}

/** The checks to fix and those to watch. */
export function pointsToFix(checks: SecurityCheck[]) {
  return {
    failed: checks.filter((c) => c.status === 'failed').length,
    warnings: checks.filter((c) => c.status === 'warning').length,
  }
}
