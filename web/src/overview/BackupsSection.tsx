import { Link } from '@tanstack/react-router'
import { Database } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { useAlerts } from '../api/alerts'
import { useBackups, useBackupSchedules } from '../api/backups'
import { useProjects } from '../api/projects'
import type { BackupSummary, ServerSummary } from '../api/types'
import { useScheduleText } from '../backups/scheduleText'
import { Panel } from '../components/Panel'
import { useFormat } from '../lib/format'
import { useNow } from '../lib/useNow'

/** When a backup ended, or started for one that never said. */
const endOf = (backup: BackupSummary) => backup.finished_at ?? backup.started_at

/** Each project's last successful backup, the oldest first, those never backed up before. */
export function BackupsSection({ servers }: { servers: ServerSummary[] }) {
  const { t } = useTranslation()
  const format = useFormat()
  const now = useNow(30_000)
  const scheduleText = useScheduleText()
  const { data: projects } = useProjects()
  const { data: backups } = useBackups()
  const { data: schedules } = useBackupSchedules()
  const { data: alerts = [] } = useAlerts()
  if (!projects || !backups) return null
  const shown = projects.filter((p) => p.state !== 'cloning')
  if (shown.length === 0) return null

  const last = new Map<string, string>()
  for (const b of backups) {
    if (b.status !== 'succeeded') continue
    const at = endOf(b)
    const known = last.get(b.project_id)
    if (!known || Date.parse(at) > Date.parse(known)) last.set(b.project_id, at)
  }
  const late = new Set(alerts.filter((a) => a.kind === 'backup_stale').map((a) => a.project_id))
  const age = (id: string) => {
    const at = last.get(id)
    return at ? Date.parse(at) : -Infinity
  }
  const rows = [...shown].sort((a, b) => age(a.id) - age(b.id) || a.name.localeCompare(b.name))

  return (
    <section className="flex flex-col gap-4">
      <div className="flex items-center gap-2">
        <h2 className="text-[14px] font-medium">{t('nav.backups')}</h2>
        <span className="flex-1" />
        <Link to="/sauvegardes" className="flex items-center gap-2 text-[11px] text-muted transition-colors hover:text-fg">
          {t('activity.viewAll')}
          <Database className="size-[13px]" strokeWidth={1.75} />
        </Link>
      </div>
      <Panel>
        <ul className="flex flex-col divide-y divide-line">
          {rows.map((p) => {
            const at = last.get(p.id)
            const server = servers.length > 1 ? servers.find((s) => s.id === p.server_id)?.name : undefined
            return (
              <li key={p.id} className="flex items-center gap-4 px-5 py-3">
                <div className="flex min-w-0 flex-1 flex-col">
                  <Link to="/projets/$projectId" params={{ projectId: p.id }} className="truncate font-medium hover:text-braise">
                    {p.name}
                  </Link>
                  <span className="truncate text-[11px] text-muted">
                    {[server, scheduleText(schedules?.find((s) => s.project_id === p.id))].filter(Boolean).join(' · ')}
                  </span>
                </div>
                <span className={`shrink-0 text-right text-[12px] whitespace-nowrap ${late.has(p.id) ? 'text-attention' : at ? '' : 'text-muted'}`}>
                  {at ? (
                    <time dateTime={at} title={format.dateTime(at)}>
                      {t('overview.backups.last', { ago: format.ago(at, now) })}
                    </time>
                  ) : (
                    t('overview.backups.never')
                  )}
                </span>
              </li>
            )
          })}
        </ul>
      </Panel>
    </section>
  )
}
