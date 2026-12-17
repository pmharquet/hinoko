import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { request } from './auth'
import type {
  AiPreset,
  AiPresetInput,
  AiToken,
  AiWorkspace,
  NewAiWorkspace,
  PushCredential,
  PushCredentialInput,
  WorkspaceDiff,
  WorkspaceStatus,
} from './types'

const json = (method: string, body: unknown): RequestInit => ({ method, body: JSON.stringify(body) })
const workspacesKey = (projectId: string) => ['workspaces', projectId] as const
const presetsKey = ['aiPresets'] as const
const tokensKey = ['aiTokens'] as const
// A mutation that sends a secret: dropped from the cache once its form is gone, so the secret goes with it.
const SECRET = { gcTime: 0 }

/** A project's AI workspaces; read again every few seconds while one is being created. */
export function useWorkspaces(projectId: string) {
  return useQuery({
    queryKey: workspacesKey(projectId),
    queryFn: () => request<AiWorkspace[]>(`/api/projects/${projectId}/workspaces`),
    refetchInterval: (query) => (query.state.data?.some((w) => w.state === 'creating') ? 3_000 : 30_000),
  })
}

/** Replaces the workspace in its project's list, or drops it (`null`). */
function useSetWorkspace(projectId: string) {
  const queryClient = useQueryClient()
  return (id: string, workspace: AiWorkspace | null) =>
    queryClient.setQueryData<AiWorkspace[]>(workspacesKey(projectId), (list) => {
      const others = list?.filter((w) => w.id !== id) ?? []
      return workspace ? (list?.some((w) => w.id === id) ? list.map((w) => (w.id === id ? workspace : w)) : [...others, workspace]) : others
    })
}

/** Creates a workspace: answered at once, while the clone runs (`creating`). */
export function useCreateWorkspace(projectId: string) {
  const set = useSetWorkspace(projectId)
  return useMutation({
    ...SECRET,
    mutationFn: (body: NewAiWorkspace) => request<AiWorkspace>(`/api/projects/${projectId}/workspaces`, json('POST', body)),
    onSuccess: (workspace) => set(workspace.id, workspace),
  })
}

/** Starts or stops a workspace's container. */
export function useWorkspaceAction(projectId: string, action: 'start' | 'stop') {
  const set = useSetWorkspace(projectId)
  return useMutation({
    mutationFn: (id: string) => request<AiWorkspace>(`/api/workspaces/${id}/${action}`, { method: 'POST' }),
    onSuccess: (workspace) => set(workspace.id, workspace),
  })
}

/** Removes a workspace and its container; its files too with `deleteFiles`. */
export function useRemoveWorkspace(projectId: string) {
  const set = useSetWorkspace(projectId)
  return useMutation({
    mutationFn: ({ id, deleteFiles }: { id: string; deleteFiles: boolean }) =>
      request<void>(`/api/workspaces/${id}${deleteFiles ? '?delete_files=true' : ''}`, { method: 'DELETE' }),
    onSuccess: (_, { id }) => set(id, null),
  })
}

const statusKey = (id: string) => ['workspace', id, 'status'] as const
const diffKey = (id: string) => ['workspace', id, 'diff'] as const

/** What git says of the workspace's clone, read in its container. */
export function useWorkspaceStatus(id: string) {
  return useQuery({ queryKey: statusKey(id), queryFn: () => request<WorkspaceStatus>(`/api/workspaces/${id}/status`), retry: false })
}

/** The changes since the last commit, as a patch. */
export function useWorkspaceDiff(id: string) {
  return useQuery({ queryKey: diffKey(id), queryFn: () => request<WorkspaceDiff>(`/api/workspaces/${id}/diff`), retry: false })
}

/** Commits every change, or pushes the branch: the answer is the status after it. */
export function useWorkspaceGit(id: string, action: 'commit' | 'push') {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (message?: string) => request<WorkspaceStatus>(`/api/workspaces/${id}/${action}`, message === undefined ? { method: 'POST' } : json('POST', { message })),
    onSuccess: (status) => {
      queryClient.setQueryData(statusKey(id), status)
      if (action === 'commit') void queryClient.invalidateQueries({ queryKey: diffKey(id) })
    },
  })
}

/** Sets (`value`) or removes (`null`) an API key of a workspace. */
export function useWorkspaceKey(projectId: string, id: string) {
  const queryClient = useQueryClient()
  return useMutation({
    ...SECRET,
    mutationFn: ({ name, value }: { name: string; value: string | null }) =>
      request<void>(`/api/workspaces/${id}/keys/${encodeURIComponent(name)}`, value === null ? { method: 'DELETE' } : json('PUT', { value })),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: workspacesKey(projectId) }),
  })
}

/** The AI agents workspaces can run: the built-in presets first. */
export function usePresets() {
  return useQuery({ queryKey: presetsKey, queryFn: () => request<AiPreset[]>('/api/ai/presets'), staleTime: 60_000 })
}

/** Adds a custom preset (no `id`), changes one, or deletes one (`input` null). */
export function useSavePreset() {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: ({ id, input }: { id?: string; input: AiPresetInput | null }) =>
      request<unknown>(id ? `/api/ai/presets/${id}` : '/api/ai/presets', input === null ? { method: 'DELETE' } : json(id ? 'PUT' : 'POST', input)),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: presetsKey }),
  })
}

/** The signed-in account's subscription tokens: their variables, never their values. */
export function useAiTokens() {
  return useQuery({ queryKey: tokensKey, queryFn: () => request<AiToken[]>('/api/ai/tokens') })
}

/** Sets (`value`) or removes (`null`) a subscription token of the signed-in account. */
export function useSetAiToken() {
  const queryClient = useQueryClient()
  return useMutation({
    ...SECRET,
    mutationFn: ({ name, value }: { name: string; value: string | null }) =>
      request<void>(`/api/ai/tokens/${encodeURIComponent(name)}`, value === null ? { method: 'DELETE' } : json('PUT', { value })),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: tokensKey }),
  })
}

const pushKey = (projectId: string) => ['projects', projectId, 'push-credential'] as const

/** What the project's workspaces clone and push with: its kind and username, never the secret. */
export function usePushCredential(projectId: string) {
  return useQuery({ queryKey: pushKey(projectId), queryFn: () => request<PushCredential | null>(`/api/projects/${projectId}/push-credential`) })
}

/** Sets (`input`) or removes (`null`) the project's push credential. */
export function useSetPushCredential(projectId: string) {
  const queryClient = useQueryClient()
  return useMutation({
    ...SECRET,
    mutationFn: (input: PushCredentialInput | null) =>
      request<void>(`/api/projects/${projectId}/push-credential`, input === null ? { method: 'DELETE' } : json('PUT', input)),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: pushKey(projectId) }),
  })
}
