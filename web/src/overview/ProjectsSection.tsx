import { Link } from '@tanstack/react-router'
import { Layers } from 'lucide-react'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useProjects } from '../api/projects'
import type { ServerSummary } from '../api/types'
import { byActivity } from '../lib/projectStatus'
import { AddProjectDialog } from '../projects/AddProjectDialog'
import { NoProjects, ProjectGrid } from '../projects/ProjectGrid'

/** Projects shown on the overview, the most recently active first. */
const SHOWN = 3

export function ProjectsSection({ servers }: { servers: ServerSummary[] }) {
  const { t } = useTranslation()
  const { data: projects } = useProjects()
  const [adding, setAdding] = useState(false)
  if (!projects) return null

  return (
    <section className="flex flex-col gap-4">
      <div className="flex items-center gap-2">
        <h2 className="text-[14px] font-medium">{t('projects.title')}</h2>
        {projects.length > 0 && <span className="text-[11px] text-muted">{projects.length}</span>}
        <span className="flex-1" />
        {projects.length > 0 && (
          <Link to="/projets" className="flex items-center gap-2 text-[11px] text-muted transition-colors hover:text-fg">
            {t('projects.all')}
            <Layers className="size-[13px]" strokeWidth={1.75} />
          </Link>
        )}
      </div>
      {projects.length === 0 ? (
        <NoProjects onAdd={() => setAdding(true)} />
      ) : (
        <ProjectGrid projects={[...projects].sort(byActivity).slice(0, SHOWN)} servers={servers} showServer={servers.length > 1} />
      )}
      {adding && <AddProjectDialog onClose={() => setAdding(false)} />}
    </section>
  )
}
