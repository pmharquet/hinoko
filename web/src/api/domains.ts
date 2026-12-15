import { type QueryClient, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { HttpError, request } from './auth'
import type { DomainHeaders, DomainHistory, DomainLimits, DomainPort, DomainRefusal, DomainsRefused, DomainSticky, DomainSummary, DomainTop, LimitsLockout, MetricRange, NewDomains, ResponseHeader, ServerNetwork } from './types'

export const domainsKey = ['domains'] as const

/** Every domain of every project; kept up to date by the live event stream (`useLiveUpdates`). */
export function useDomains() {
  return useQuery({
    queryKey: domainsKey,
    queryFn: () => request<DomainSummary[]>('/api/domains'),
  })
}

/** A domain's traffic and checks over a period, in `buckets` slots, and its uptime; refreshed every minute while shown. */
export function useDomainHistory(id: string, range: MetricRange, buckets: number) {
  return useQuery({
    queryKey: ['domainHistory', id, range, buckets],
    queryFn: () => request<DomainHistory>(`/api/domains/${id}/history?range=${range}&buckets=${buckets}`),
    refetchInterval: 60_000,
    placeholderData: (previous) => previous,
  })
}

/** The paths and clients that asked for a domain most, read from its server's access log when shown. */
export function useDomainTop(id: string, enabled: boolean) {
  return useQuery({
    queryKey: ['domainTop', id],
    queryFn: () => request<DomainTop>(`/api/domains/${id}/top`),
    enabled,
    staleTime: 60_000,
    retry: false,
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

/** Adds a list of names, all or none; a refusal is read with `refusedNames`. */
export function useAddDomains(projectId: string) {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (body: NewDomains) => request<DomainSummary[]>(`/api/projects/${projectId}/domains`, { method: 'POST', body: JSON.stringify(body) }),
    onSuccess: (added) => {
      // Unchecked: live events may already have brought them, checked.
      const known = new Set(queryClient.getQueryData<DomainSummary[]>(domainsKey)?.map((d) => d.id))
      for (const domain of added) if (!known.has(domain.id)) upsertDomain(queryClient, domain)
    },
  })
}

/** The names the hub refused, when it refused a list (nothing was added); null for other errors. */
export function refusedNames(error: unknown): DomainRefusal[] | null {
  if (!(error instanceof HttpError) || error.message !== 'domains_refused') return null
  return (error.body as DomainsRefused | undefined)?.refused ?? null
}

/** Sets or clears the port or the container the domain leads to; the hub checks it again right after. */
export function useSetDomainTarget(id: string) {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (target: DomainPort) => request<DomainSummary>(`/api/domains/${id}/port`, { method: 'PUT', body: JSON.stringify(target) }),
    onSuccess: (domain) => upsertDomain(queryClient, domain),
  })
}

/** Replaces the response headers the domain sets; the hub checks them and sends them to the proxy. */
export function useSetDomainHeaders(id: string) {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (headers: ResponseHeader[]) => request<DomainSummary>(`/api/domains/${id}/headers`, { method: 'PUT', body: JSON.stringify({ headers } satisfies DomainHeaders) }),
    onSuccess: (domain) => upsertDomain(queryClient, domain),
  })
}

/** Replaces who may reach the domain and how large a request may be; the hub checks them and sends them to the proxy. */
export function useSetDomainLimits(id: string) {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (limits: DomainLimits) => request<DomainSummary>(`/api/domains/${id}/limits`, { method: 'PUT', body: JSON.stringify(limits) }),
    onSuccess: (domain) => upsertDomain(queryClient, domain),
  })
}

/** Sets whether a visitor stays on the same container of a spread service; the hub sends it to the proxy. */
export function useSetDomainSticky(id: string) {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (sticky: boolean) => request<DomainSummary>(`/api/domains/${id}/sticky`, { method: 'PUT', body: JSON.stringify({ sticky } satisfies DomainSticky) }),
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

/** The address the domain's proxy checks for this page when it is not in `allowed`: the hub says none when they cover it or it cannot tell. */
export function useLimitsLockout(id: string, allowed: string[], enabled: boolean) {
  return useQuery({
    queryKey: ['limitsLockout', id, allowed],
    queryFn: () => request<LimitsLockout>(`/api/domains/${id}/limits/lockout`, { method: 'POST', body: JSON.stringify({ allowed, max_request_mb: null }) }),
    enabled,
    retry: false,
  })
}
