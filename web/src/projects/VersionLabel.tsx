import { Folder, GitBranch, Tag } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import type { ProjectSummary } from '../api/types'
import { updateOf } from '../lib/refs'

/** The branch or release checked out, with what it is behind on: `main +3`, `v0.1.0 ↑ v0.2.0`; a folder without git says so. */
export function VersionLabel({ project, className = '' }: { project: ProjectSummary; className?: string }) {
  const { t } = useTranslation()
  if (project.kind === 'folder')
    return (
      <span className={`flex min-w-0 items-center gap-[5px] ${className}`}>
        <Folder aria-hidden="true" className="size-[11px] shrink-0" />
        <span className="truncate">{t('projects.plainFolder')}</span>
      </span>
    )
  const repo = project.repo
  if (!repo) return <span className={className}>—</span>
  const release = project.track.kind === 'release'
  // Following releases, the tag says more than the branch (usually none: a detached HEAD).
  const name = release ? (repo.tag ?? repo.branch) : (repo.branch ?? repo.tag)
  const update = updateOf(project)
  const Icon = release && repo.tag ? Tag : GitBranch
  return (
    <span className={`flex min-w-0 items-center gap-[5px] ${className}`}>
      <Icon aria-hidden="true" className="size-[11px] shrink-0" />
      <span className="truncate">{name ?? t('projects.detached')}</span>
      {update?.kind === 'commits' && (
        <span className="shrink-0 font-medium text-surveiller" title={t('version.behind', { count: update.count })}>
          +{update.count}
          <span className="sr-only"> {t('version.behind', { count: update.count })}</span>
        </span>
      )}
      {update?.kind === 'release' && (
        <span className="shrink-0 font-medium text-surveiller" title={t('version.newRelease', { tag: update.tag })}>
          ↑ {update.tag}
          <span className="sr-only"> {t('version.newRelease', { tag: update.tag })}</span>
        </span>
      )}
    </span>
  )
}
