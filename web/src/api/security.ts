import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { request } from './auth'
import type { AccountSession, AgentTokenInfo, Hardening, SignInJournal } from './types'

const signInsKey = ['security', 'sign-ins'] as const
const sessionsKey = ['security', 'sessions'] as const
export const tokensKey = ['security', 'tokens'] as const

/** The sign-in journal and the addresses refused right now. */
export function useSignIns() {
  return useQuery({ queryKey: signInsKey, queryFn: () => request<SignInJournal>('/api/security/sign-ins'), refetchInterval: 15_000 })
}

/** Live sessions of every account. */
export function useAllSessions() {
  return useQuery({ queryKey: sessionsKey, queryFn: () => request<AccountSession[]>('/api/security/sessions'), refetchInterval: 30_000 })
}

export function useRevokeAnySession() {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (id: string) => request<void>(`/api/security/sessions/${id}`, { method: 'DELETE' }),
    onSettled: () => queryClient.invalidateQueries({ queryKey: sessionsKey }),
  })
}

export function useAgentTokens() {
  return useQuery({ queryKey: tokensKey, queryFn: () => request<AgentTokenInfo[]>('/api/security/tokens'), refetchInterval: 30_000 })
}

export function useHardening() {
  return useQuery({ queryKey: ['security', 'hardening'], queryFn: () => request<Hardening>('/api/security/hardening'), staleTime: 60_000 })
}
