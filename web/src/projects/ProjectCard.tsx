import { Link } from '@tanstack/react-router'
import { useTranslation } from 'react-i18next'
import { useDomains } from '../api/domains'
import type { ProjectSummary, ServerSummary } from '../api/types'
import { Panel } from '../components/Panel'
import { StatusPill } from '../components/StatusPill'
import { useFormat } from '../lib/format'
import { projectStatus, stackOf } from '../lib/projectStatus'
import { ProjectMenu } from './ProjectMenu'
import { VersionLabel } from './VersionLabel'

/** A project at a glance, as on the mock-up's overview. */
export function ProjectCard({
  project,
  server,
  showServer,
  now,
}: {
  project: ProjectSummary
  server: ServerSummary | undefined
  /** Name the server under the project (lists mixing servers). */
  showServer: boolean
  now: number
}) {
  const { t } = useTranslation()
  const format = useFormat()
  const { status, tone } = projectStatus(project, server)
  const head = project.repo?.head
  const stack = stackOf(project)
  const { data: domains } = useDomains()
  // The project's primary domain, as on the mock-up; its path when it has none.
  const domain = domains?.find((d) => d.project_id === project.id && d.primary)?.hostname
  const place = domain ?? project.path
  const subtitle = showServer && server ? `${server.name} · ${place}` : place

  return (
    <Panel className="relative flex min-w-0 flex-col gap-[17px] p-[18px] transition-colors duration-300 focus-within:border-[#3a3340] hover:border-[#3a3340]">
      <div className="flex items-center gap-[10px]">
        <Monogram name={project.name} />
        <div className="min-w-0 flex-1">
          {/* The link covers the whole card; the menu sits above it. */}
          <Link
            to="/projets/$projectId"
            params={{ projectId: project.id }}
            className="block truncate font-medium outline-none after:absolute after:inset-0 after:rounded-lg focus-visible:after:ring-2 focus-visible:after:ring-braise/60"
          >
            {project.name}
          </Link>
          <p className="truncate text-[11px] text-muted" title={domain ? `${subtitle} (${project.path})` : subtitle}>
            {subtitle}
          </p>
        </div>
        <ProjectMenu project={project} className="relative z-10 -mr-1" />
      </div>

      <div className="flex min-w-0 items-center gap-2">
        <StatusPill tone={tone} flame bare>
          {t(`projectStatus.${status}`)}
        </StatusPill>
        <span className="flex-1" />
        {stack && <span className="truncate text-[11px] text-muted">{stack}</span>}
      </div>

      <div className="flex flex-col gap-[6px] border-t border-line pt-[11px]">
        {project.state === 'failed' ? (
          <p className="truncate text-panne" title={project.error ?? undefined}>
            {project.error?.split('\n').at(-1) ?? t('projectStatus.cloneFailed')}
          </p>
        ) : project.state === 'cloning' ? (
          <p className="truncate text-muted">{t('projects.cloningHint')}</p>
        ) : project.kind === 'folder' ? (
          <p className="truncate text-muted">{t('projects.noVersionTracking')}</p>
        ) : (
          <p className={`truncate ${head ? '' : 'text-muted'}`} title={head?.summary}>
            {head?.summary ?? t('projects.noCommit')}
          </p>
        )}
        <div className="flex min-w-0 items-center gap-[5px] text-[11px] text-muted">
          <VersionLabel project={project} className="min-w-0 flex-1" />
          {head && (
            <time dateTime={head.at} title={format.dateTime(head.at)} className="shrink-0">
              {format.ago(head.at, now)}
            </time>
          )}
        </div>
      </div>
    </Panel>
  )
}

export function Monogram({ name, large }: { name: string; large?: boolean }) {
  return (
    <span
      aria-hidden="true"
      className={`grid shrink-0 place-items-center rounded-md bg-[#221d27] font-medium ${large ? 'size-[38px] text-[15px]' : 'size-8'}`}
    >
      {[...name.trim()][0]?.toUpperCase() ?? '?'}
    </span>
  )
}
