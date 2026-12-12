import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { request } from './auth'
import { domainsKey } from './domains'
import type { GateSetting, ProjectGate } from './types'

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
