import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { request } from './auth'
import { domainsKey } from './domains'
import type { GateSetting, GateToken, GateTokenSecret, NewGateToken, ProjectGate } from './types'

export const gateKey = (projectId: string) => ['gate', projectId] as const

/** The sign-in gate in front of a project's domains. */
export function useProjectGate(projectId: string) {
  return useQuery({
    queryKey: gateKey(projectId),
    queryFn: () => request<ProjectGate>(`/api/projects/${projectId}/gate`),
  })
}

/** Turns the gate on or off and sets its open paths. */
export function useSetProjectGate(projectId: string) {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (setting: GateSetting) =>
      request<ProjectGate>(`/api/projects/${projectId}/gate`, { method: 'PUT', body: JSON.stringify(setting) }),
    onSuccess: (gate) => {
      queryClient.setQueryData(gateKey(projectId), gate)
      // Each domain says whether it is protected.
      void queryClient.invalidateQueries({ queryKey: domainsKey })
    },
  })
}

export const gateTokensKey = (projectId: string) => ['gate', projectId, 'tokens'] as const

/** The access tokens that let scripts through a project's sign-in protection. */
export function useGateTokens(projectId: string) {
  return useQuery({
    queryKey: gateTokensKey(projectId),
    queryFn: () => request<GateToken[]>(`/api/projects/${projectId}/gate/tokens`),
  })
}

/** Creates an access token: the answer holds it, shown this once. */
export function useCreateGateToken(projectId: string) {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (token: NewGateToken) =>
      request<GateTokenSecret>(`/api/projects/${projectId}/gate/tokens`, { method: 'POST', body: JSON.stringify(token) }),
    onSuccess: () => void queryClient.invalidateQueries({ queryKey: gateTokensKey(projectId) }),
  })
}

/** Revokes an access token: the gate refuses it within seconds. */
export function useRevokeGateToken(projectId: string) {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (tokenId: string) => request<void>(`/api/projects/${projectId}/gate/tokens/${tokenId}`, { method: 'DELETE' }),
    onSuccess: () => void queryClient.invalidateQueries({ queryKey: gateTokensKey(projectId) }),
  })
}
