import { FolderGit2, Plus } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import type { ProjectSummary, ServerSummary } from '../api/types'
import { DocsLink } from '../components/DocsLink'
import { Panel } from '../components/Panel'
import { useNow } from '../lib/useNow'
import { ProjectCard } from './ProjectCard'

export function ProjectGrid({ projects, servers, showServer }: { projects: ProjectSummary[]; servers: ServerSummary[]; showServer: boolean }) {
  const now = useNow(30_000)
  return (
    <div className="grid grid-cols-1 gap-[14px] sm:grid-cols-2 xl:grid-cols-3">
      {projects.map((p) => (
        <ProjectCard key={p.id} project={p} server={servers.find((s) => s.id === p.server_id)} showServer={showServer} now={now} />
      ))}
    </div>
  )
}

/** No project yet: what a project is, and the way to add one. */
export function NoProjects({ onAdd, hint }: { onAdd: () => void; hint?: string }) {
  const { t } = useTranslation()
  return (
    <Panel className="flex flex-col items-start gap-3 px-[18px] py-[18px] sm:flex-row sm:items-center">
      <FolderGit2 className="size-5 shrink-0 text-muted" strokeWidth={1.5} />
      <div className="min-w-0 flex-1">
        <p className="font-medium">{t('projects.empty')}</p>
        <p className="mt-[2px] text-muted">
          {hint ?? (
            <>
              {t('projects.emptyHint')} <DocsLink section="projects" />
            </>
          )}
        </p>
      </div>
      <AddProjectButton onClick={onAdd} />
    </Panel>
  )
}

export function AddProjectButton({ onClick }: { onClick: () => void }) {
  const { t } = useTranslation()
  return (
    <button
      type="button"
      onClick={onClick}
      className="flex shrink-0 items-center gap-2 rounded-md bg-braise px-3 py-[7px] font-medium text-bg transition-opacity hover:opacity-90"
    >
      <Plus className="size-[14px]" strokeWidth={2} />
      {t('projects.add')}
    </button>
  )
}
