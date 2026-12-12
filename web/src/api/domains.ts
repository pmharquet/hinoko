import { type QueryClient, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { request } from './auth'
import type { DomainSummary, ServerNetwork } from './types'

export const domainsKey = ['domains'] as const

/** Every domain of every project; kept up to date by the live event stream (`useLiveUpdates`). */
export function useDomains() {
  return useQuery({
    queryKey: domainsKey,
    queryFn: () => request<DomainSummary[]>('/api/domains'),
    refetchInterval: 60_000,
  })
}

/** What each agent last reported about its server's network. */
export function useNetwork() {
  return useQuery({
    queryKey: ['network'],
    queryFn: () => request<ServerNetwork[]>('/api/network'),
    refetchInterval: 15_000,
  })
}

/** Adds or replaces a domain in the cache, primary ones first as the hub lists them. */
export function upsertDomain(queryClient: QueryClient, domain: DomainSummary) {
  queryClient.setQueryData<DomainSummary[]>(domainsKey, (domains) => {
    if (!domains) return domains
    const rest = domains.filter((d) => d.id !== domain.id)
    return [...rest, domain].sort((a, b) => Number(b.primary) - Number(a.primary) || a.hostname.localeCompare(b.hostname))
  })
}

/** A mutation answered with the domain, which replaces it in the cache. */
function useDomainAction(path: string, method: string) {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: () => request<DomainSummary>(path, { method }),
    onSuccess: (domain) => {
      upsertDomain(queryClient, domain)
      // Making a domain primary demotes another: the live event says so, a reload makes sure.
      void queryClient.invalidateQueries({ queryKey: domainsKey })
    },
  })
}

export function useAddDomain(projectId: string) {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (hostname: string) =>
      request<DomainSummary>(`/api/projects/${projectId}/domains`, { method: 'POST', body: JSON.stringify({ hostname }) }),
    onSuccess: (domain) => upsertDomain(queryClient, domain),
  })
}

/** Checks the domain now (takes a few seconds). */
export const useRecheckDomain = (id: string) => useDomainAction(`/api/domains/${id}/check`, 'POST')
export const useSetPrimaryDomain = (id: string) => useDomainAction(`/api/domains/${id}/primary`, 'PUT')

export function useRemoveDomain(id: string) {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: () => request<void>(`/api/domains/${id}`, { method: 'DELETE' }),
    onSuccess: () => void queryClient.invalidateQueries({ queryKey: domainsKey }),
  })
}
