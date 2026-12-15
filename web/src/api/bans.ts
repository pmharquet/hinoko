import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { request } from './auth'
import type { AutoBanRule, BanAllowlist, BanOverview, NewBan } from './types'

const bansKey = ['bans'] as const

/** The bans in force, the addresses never banned and each server's firewall; every 2 s while a server applies them. */
export function useBans() {
  return useQuery({
    queryKey: bansKey,
    queryFn: () => request<BanOverview>('/api/bans'),
    refetchInterval: (query) => (query.state.data?.servers.some((s) => s.applying) ? 2_000 : 15_000),
  })
}

export function useBan() {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (ban: NewBan) => request<void>('/api/bans', { method: 'POST', body: JSON.stringify(ban) }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: bansKey }),
  })
}

export function useLiftBan() {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (address: string) => request<void>(`/api/bans/${encodeURIComponent(address)}`, { method: 'DELETE' }),
    onSettled: () => queryClient.invalidateQueries({ queryKey: bansKey }),
  })
}

export function useSetBanAllowlist() {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (allowlist: BanAllowlist) => request<string[]>('/api/bans/allowlist', { method: 'PUT', body: JSON.stringify(allowlist) }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: bansKey }),
  })
}

/** Saves the automatic ban rule. */
export function useSetBanRule() {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (rule: AutoBanRule) => request<AutoBanRule>('/api/bans/rule', { method: 'PUT', body: JSON.stringify(rule) }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: bansKey }),
  })
}
