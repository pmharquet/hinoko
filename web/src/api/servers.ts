import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { request } from './auth'
import { serversKey } from './hub'
import { projectsKey } from './projects'
import type { PendingServer, ProjectSummary, ServerCredentials, ServerName, ServerSummary } from './types'

export const pendingKey = ['servers', 'pending'] as const

const json = (method: string, body: unknown): RequestInit => ({ method, body: JSON.stringify(body) })
const pendingPath = (name: string) => `/api/servers/pending/${encodeURIComponent(name)}`

/** Servers whose token is issued but whose agent never connected; asked again when one connects (`server_online`). */
export function usePendingServers() {
  return useQuery({
    queryKey: pendingKey,
    queryFn: () => request<PendingServer[]>('/api/servers/pending'),
  })
}

/** Issues the token of a new server: the answer is shown once. */
export function useAddServer() {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (body: ServerName) => request<ServerCredentials>('/api/servers', json('POST', body)),
    onSuccess: () => void queryClient.invalidateQueries({ queryKey: pendingKey }),
  })
}

export function useRenameServer(id: string) {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (body: ServerName) => request<ServerSummary>(`/api/servers/${id}`, json('PATCH', body)),
    onSuccess: (server) =>
      queryClient.setQueryData<ServerSummary[]>(serversKey, (servers) => servers?.map((s) => (s.id === server.id ? server : s))),
  })
}

/** Replaces the token of a server (by id) or of a pending one (by name). */
export function useRotateToken(target: { id: string } | { pending: string }) {
  return useMutation({
    mutationFn: () =>
      request<ServerCredentials>('id' in target ? `/api/servers/${target.id}/token` : pendingPath(target.pending), { method: 'POST' }),
  })
}

/** Forgets a server, with its metrics and projects. */
export function useRemoveServer() {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (id: string) => request<void>(`/api/servers/${id}`, { method: 'DELETE' }),
    onSuccess: (_, id) => {
      queryClient.setQueryData<ServerSummary[]>(serversKey, (servers) => servers?.filter((s) => s.id !== id))
      queryClient.setQueryData<ProjectSummary[]>(projectsKey, (projects) => projects?.filter((p) => p.server_id !== id))
    },
  })
}

/** Withdraws the token of a server that never connected. */
export function useCancelPending() {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (name: string) => request<void>(pendingPath(name), { method: 'DELETE' }),
    onSuccess: (_, name) => queryClient.setQueryData<PendingServer[]>(pendingKey, (pending) => pending?.filter((p) => p.name !== name)),
  })
}
