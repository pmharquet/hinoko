import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { request } from './auth'
import type { CloneProject, CommitInfo, DirListing, NewProject, ProjectSummary, RenameProject } from './types'

export const projectsKey = ['projects'] as const

const json = (method: string, body: unknown): RequestInit => ({ method, body: JSON.stringify(body) })

/** Every project; kept up to date by the live event stream (`useLiveUpdates`). */
export function useProjects() {
  return useQuery({
    queryKey: projectsKey,
    queryFn: () => request<ProjectSummary[]>('/api/projects'),
    refetchInterval: 60_000,
  })
}

/** The project's recent commits, read from its server (fails while it is offline). */
export function useCommits(project: ProjectSummary | undefined, enabled: boolean) {
  return useQuery({
    queryKey: ['projects', project?.id, 'commits', project?.repo?.head?.sha],
    enabled: project !== undefined && enabled,
    queryFn: () => request<CommitInfo[]>(`/api/projects/${project!.id}/commits`),
    placeholderData: keepPreviousData,
    retry: false,
  })
}

/** The folders inside `path` on a server, for the file browser. */
export function useDirectory(serverId: string | undefined, path: string) {
  return useQuery({
    queryKey: ['files', serverId, path],
    enabled: serverId !== undefined,
    queryFn: () => request<DirListing>(`/api/servers/${serverId}/files?path=${encodeURIComponent(path)}`),
    placeholderData: keepPreviousData,
    retry: false,
    staleTime: 10_000,
  })
}

function useSaveProject<T>(path: string) {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (body: T) => request<ProjectSummary>(path, json('POST', body)),
    onSuccess: (project) =>
      queryClient.setQueryData<ProjectSummary[]>(projectsKey, (projects) =>
        projects && !projects.some((p) => p.id === project.id) ? [...projects, project] : projects,
      ),
  })
}

export const useAddProject = () => useSaveProject<NewProject>('/api/projects')
export const useCloneProject = () => useSaveProject<CloneProject>('/api/projects/clone')

/** Changes the name shown in hinoko; the folder on the server keeps its name. */
export function useRenameProject(id: string) {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (body: RenameProject) => request<ProjectSummary>(`/api/projects/${id}`, json('PATCH', body)),
    onSuccess: (project) =>
      queryClient.setQueryData<ProjectSummary[]>(projectsKey, (projects) => projects?.map((p) => (p.id === project.id ? project : p))),
  })
}

/** Stops tracking a project; its files stay on the server. */
export function useRemoveProject() {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (id: string) => request<void>(`/api/projects/${id}`, { method: 'DELETE' }),
    onSuccess: (_, id) =>
      queryClient.setQueryData<ProjectSummary[]>(projectsKey, (projects) => projects?.filter((p) => p.id !== id)),
  })
}
