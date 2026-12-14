import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { request } from './auth'
import type { DeploymentLog, DeploymentSummary, StartDeployment } from './types'

export const deploymentsKey = (projectId: string) => ['projects', projectId, 'deployments'] as const
export const deploymentLogKey = (id: string) => ['deployments', id, 'log'] as const
export const latestDeploymentsKey = ['deployments', 'latest'] as const
/** How many the hub lists across projects. */
const LATEST = 50
/** Longest output of a deployment the hub keeps, in bytes (`MAX_DEPLOYMENT_LOG`). */
export const MAX_DEPLOYMENT_LOG = 512 * 1024

/** The latest deployments of every project, newest first; kept up to date live. */
export function useLatestDeployments() {
  return useQuery({
    queryKey: latestDeploymentsKey,
    queryFn: () => request<DeploymentSummary[]>('/api/deployments'),
  })
}

/** The project's latest deployments, newest first; kept up to date by the live event stream. */
export function useDeployments(projectId: string) {
  return useQuery({
    queryKey: deploymentsKey(projectId),
    queryFn: () => request<DeploymentSummary[]>(`/api/projects/${projectId}/deployments`),
  })
}

/** A deployment's output; grows live while it runs. */
export function useDeploymentLog(id: string, enabled: boolean) {
  return useQuery({
    queryKey: deploymentLogKey(id),
    enabled,
    queryFn: () => request<DeploymentLog>(`/api/deployments/${id}/log`),
    staleTime: Infinity,
  })
}

/**
 * A log with more output: none once it was cut, and never longer than the hub keeps
 * (a string is never more characters than its UTF-8 bytes).
 */
export function appendDeploymentLog(current: DeploymentLog, text: string, truncated: boolean): DeploymentLog {
  if (current.truncated) return current
  const log = current.log + text
  return log.length > MAX_DEPLOYMENT_LOG ? { log: log.slice(0, MAX_DEPLOYMENT_LOG), truncated: true } : { log, truncated }
}

/** Switches to a target, if given, then runs the project's commands, on the server. */
export function useStartDeployment(projectId: string) {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (body: StartDeployment) =>
      request<DeploymentSummary>(`/api/projects/${projectId}/deploy`, { method: 'POST', body: JSON.stringify(body) }),
    onSuccess: (deployment) => upsertDeployment(queryClient, deployment),
  })
}

/** Puts a deployment at its place in its project's list and in the latest ones. */
export function upsertDeployment(queryClient: ReturnType<typeof useQueryClient>, deployment: DeploymentSummary) {
  const upsert = (list: DeploymentSummary[] | undefined) =>
    list?.some((d) => d.id === deployment.id) ? list.map((d) => (d.id === deployment.id ? deployment : d)) : list && [deployment, ...list]
  queryClient.setQueryData<DeploymentSummary[]>(deploymentsKey(deployment.project_id), upsert)
  queryClient.setQueryData<DeploymentSummary[]>(latestDeploymentsKey, (list) => upsert(list)?.slice(0, LATEST))
  // A new deployment starts with an empty log, already followed live.
  if (deployment.status === 'running' && !queryClient.getQueryData(deploymentLogKey(deployment.id)))
    queryClient.setQueryData<DeploymentLog>(deploymentLogKey(deployment.id), { log: '', truncated: false })
}
