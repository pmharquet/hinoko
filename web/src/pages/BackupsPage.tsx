import { Link } from '@tanstack/react-router'
import { Database } from 'lucide-react'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useBackups, useBackupSchedules, useHubBackups } from '../api/backups'
import { useServers } from '../api/hub'
import { useProjects } from '../api/projects'
import type { BackupSchedule, BackupSummary, ProjectSummary, ServerSummary } from '../api/types'
import { BackupList } from '../backups/BackupList'
import { BackUpDialog } from '../backups/BackupPanel'
import { HubBackups } from '../backups/HubBackups'
import { useScheduleText } from '../backups/scheduleText'
import { HubError } from '../components/HubError'
import { Panel } from '../components/Panel'
import { Rise } from '../components/Rise'
import { backupBlock, isRunning } from '../lib/backup'
import { useFormat } from '../lib/format'
import { SECONDARY } from '../lib/styles'
import { useNow } from '../lib/useNow'
import { Monogram } from '../projects/ProjectCard'

/** The hub database, then every project, with their schedules and backups, live. */
export function BackupsPage() {
  const { t } = useTranslation()
  const { data: backups, isError, isFetching, refetch } = useBackups()
  const { data: schedules } = useBackupSchedules()
  const { data: projects } = useProjects()
  const { data: servers = [] } = useServers()
  const { data: hubBackups } = useHubBackups()

  if (isError && !backups) return <HubError onRetry={() => void refetch()} retrying={isFetching} />
  const running = (backups?.filter(isRunning).length ?? 0) + (hubBackups?.filter((b) => b.status === 'running').length ?? 0)
  const sorted = [...(projects ?? [])].filter((p) => p.state !== 'cloning').sort((a, b) => a.name.localeCompare(b.name))

  return (
    <div className="flex flex-col gap-6 px-4 pt-7 pb-10 sm:px-6 lg:px-9 lg:pt-9">
      <Rise index={0} className="flex flex-wrap items-center gap-3">
        <h1 className="text-[26px] leading-[1.3] font-semibold">{t('nav.backups')}</h1>
        {running > 0 && <span className="text-encours">{t('backups.runningCount', { count: running })}</span>}
      </Rise>
      <Rise index={1}>
        <HubBackups />
      </Rise>
      {!projects || !backups ? (
        <p className="text-muted">{t('common.loading')}</p>
      ) : sorted.length === 0 ? (
        <Rise index={2}>
          <Panel className="px-5 py-4 text-muted">{t('backups.noProjects')}</Panel>
        </Rise>
      ) : (
        sorted.map((p, i) => (
          <Rise key={p.id} index={i + 2}>
            <ProjectBackups
              project={p}
              server={servers.find((s) => s.id === p.server_id)}
              backups={backups.filter((b) => b.project_id === p.id)}
              schedule={schedules?.find((s) => s.project_id === p.id)}
            />
          </Rise>
        ))
      )}
    </div>
  )
}

function ProjectBackups({
  project,
  server,
  backups,
  schedule,
}: {
  project: ProjectSummary
  server: ServerSummary | undefined
  backups: BackupSummary[]
  schedule: BackupSchedule | undefined
}) {
  const { t } = useTranslation()
  const format = useFormat()
  const now = useNow(30_000)
  const scheduleText = useScheduleText()
  const [confirming, setConfirming] = useState(false)
  const busy = backups.some(isRunning)
  const blocked = backupBlock(project, server, busy)
  const kept = backups.filter((b) => b.status === 'succeeded')
  const total = kept.reduce((sum, b) => sum + (b.size ?? 0), 0)
  const last = kept[0]

  return (
    <section className="flex flex-col gap-3">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
        <Monogram name={project.name} />
        <div className="flex min-w-0 flex-1 flex-col">
          <Link to="/projets/$projectId" params={{ projectId: project.id }} className="truncate font-medium hover:text-braise">
            {project.name}
          </Link>
          <span className="text-[11.5px] text-muted">
            {[
              server?.name,
              scheduleText(schedule),
              kept.length > 0 ? t('backups.total', { count: kept.length, size: format.bytes(total) }) : null,
              last ? t('backups.last', { ago: format.ago(last.started_at, now) }) : null,
            ]
              .filter(Boolean)
              .join(' · ')}
          </span>
        </div>
        <button
          type="button"
          className={`${SECONDARY} flex items-center gap-2`}
          disabled={!!blocked}
          title={blocked && blocked !== 'backupRunning' ? t(`backups.blocked.${blocked}`) : undefined}
          onClick={() => setConfirming(true)}
        >
          <Database className="size-[12px]" />
          {busy ? t('backups.running') : t('backups.backUpNow')}
        </button>
      </div>
      <BackupList project={project} server={server} backups={backups} />
      {confirming && <BackUpDialog project={project} server={server} onClose={() => setConfirming(false)} />}
    </section>
  )
}
