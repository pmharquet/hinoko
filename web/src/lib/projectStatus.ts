import type { ProjectSummary, ServerSummary } from '../api/types'
import type { Tone } from './tones'

export type ProjectStatus = 'cloning' | 'cloneFailed' | 'serverOffline' | 'missing' | 'modified' | 'clean' | 'present'

const TONE: Record<ProjectStatus, Tone> = {
  cloning: 'encours',
  cloneFailed: 'panne',
  serverOffline: 'panne',
  missing: 'attention',
  modified: 'surveiller',
  clean: 'ok',
  present: 'ok',
}

/** The one status shown for a project, most important first; its label is `projectStatus.<status>`. */
export function projectStatus(project: ProjectSummary, server: ServerSummary | undefined): { status: ProjectStatus; tone: Tone } {
  const status: ProjectStatus =
    project.state === 'cloning'
      ? 'cloning'
      : project.state === 'failed'
        ? 'cloneFailed'
        : !server?.online
          ? 'serverOffline'
          : !project.found
            ? 'missing'
            : project.kind === 'folder'
              ? 'present'
              : project.repo?.dirty
                ? 'modified'
                : 'clean'
  return { status, tone: TONE[status] }
}

/** The framework or language detected in the project's folder, a git repository or not. */
export function stackOf(project: ProjectSummary): string | null {
  return (project.kind === 'folder' ? project.folder?.stack : project.repo?.stack) ?? null
}

/** Most recent activity first: last commit, else when the project was added. */
export function byActivity(a: ProjectSummary, b: ProjectSummary) {
  const at = (p: ProjectSummary) => Date.parse(p.repo?.head?.at ?? p.created_at)
  return at(b) - at(a)
}
