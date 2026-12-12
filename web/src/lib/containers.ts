import type { ContainerInfo, ContainerList, ProjectSummary } from '../api/types'
import type en from '../locales/en.json'
import type { Tone } from './tones'

/** Key of a container's status under `containers.status`. */
export type ContainerStatus = keyof typeof en.containers.status

/** What a container's flame and label say: Docker's state, refined by its health check and exit code. */
export function containerStatus(c: ContainerInfo): { status: ContainerStatus; tone: Tone } {
  switch (c.state) {
    case 'running':
      if (c.health === 'unhealthy') return { status: 'unhealthy', tone: 'attention' }
      if (c.health === 'starting') return { status: 'starting', tone: 'encours' }
      return { status: 'running', tone: 'ok' }
    // Waiting to be started again by its restart policy: usually a crash loop.
    case 'restarting':
      return { status: 'restarting', tone: 'attention' }
    case 'paused':
      return { status: 'paused', tone: 'veille' }
    case 'created':
      return { status: 'created', tone: 'veille' }
    case 'removing':
      return { status: 'removing', tone: 'attention' }
    case 'dead':
      return { status: 'dead', tone: 'panne' }
    case 'exited':
      return c.exit_code ? { status: 'failed', tone: 'panne' } : { status: 'exited', tone: 'veille' }
  }
}

/** Whether the container runs (or is about to): it can be stopped or restarted, not started. */
export const isUp = (c: ContainerInfo) => c.state === 'running' || c.state === 'restarting' || c.state === 'paused'

/** The same folder, whatever trailing slashes. */
const samePath = (a: string, b: string) => a.replace(/\/+$/, '') === b.replace(/\/+$/, '')

/** Whether Docker Compose started the container from the project's folder (as the hub decides). */
export const belongsTo = (c: ContainerInfo, project: ProjectSummary) => !!c.working_dir && samePath(c.working_dir, project.path)

/** How many containers each project has, by project id, from its server's list. */
export function countByProject(projects: ProjectSummary[], lists: { serverId: string; list: ContainerList }[]): Record<string, number> {
  const counts: Record<string, number> = {}
  for (const project of projects) {
    const list = lists.find((l) => l.serverId === project.server_id)?.list
    counts[project.id] = list?.containers.filter((c) => belongsTo(c, project)).length ?? 0
  }
  return counts
}

/** The `/logs` page on a container. */
export const logsLink = (serverId: string, container?: string) => ({ to: '/logs' as const, search: { server: serverId, container } })
