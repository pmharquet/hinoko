import { Database, Download, Trash2 } from 'lucide-react'
import { useState } from 'react'
import { Trans, useTranslation } from 'react-i18next'
import { useDeleteHubBackup, useHubBackupSchedule, useHubBackups, useSetHubBackupSchedule, useStartHubBackup } from '../api/backups'
import { useServers } from '../api/hub'
import type { HubBackupSummary, ServerSummary } from '../api/types'
import { Dialog } from '../components/Dialog'
import { DocsLink } from '../components/DocsLink'
import { LoadState } from '../components/LoadState'
import { Panel } from '../components/Panel'
import { StatusPill, type Tone } from '../components/StatusPill'
import { useApiError } from '../lib/apiError'
import { useFormat } from '../lib/format'
import { CONFIRM, DANGER, SECONDARY } from '../lib/styles'
import { useNow } from '../lib/useNow'
import { IconButton } from './BackupList'
import { ScheduleEditor } from './BackupPanel'
import { DownloadDialog } from './DownloadDialog'
import { useScheduleText } from './scheduleText'

/** The hub database: backing it up now, on a schedule, and its backups. */
export function HubBackups() {
  const { t } = useTranslation()
  const format = useFormat()
  const now = useNow(30_000)
  const scheduleText = useScheduleText()
  const backupsQuery = useHubBackups()
  const scheduleQuery = useHubBackupSchedule()
  const backups = backupsQuery.data
  const schedule = scheduleQuery.data
  const { data: servers = [] } = useServers()
  const save = useSetHubBackupSchedule()
  const [confirming, setConfirming] = useState(false)
  const busy = !!backups?.some((b) => b.status === 'running')
  const kept = backups?.filter((b) => b.status === 'succeeded') ?? []
  const total = kept.reduce((sum, b) => sum + (b.size ?? 0), 0)
  const last = kept[0]
  const server = servers.find((s) => s.id === backups?.find((b) => b.server_id)?.server_id)

  return (
    <section className="flex flex-col gap-3">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
        <span aria-hidden="true" className="grid size-8 shrink-0 place-items-center rounded-md bg-[#221d27] text-braise">
          <Database className="size-[14px]" />
        </span>
        <div className="flex min-w-0 flex-1 flex-col">
          <h2 className="truncate font-medium">{t('hubBackups.title')}</h2>
          <span className="text-[11.5px] text-muted">
            {[
              server?.name,
              schedule && scheduleText(schedule),
              kept.length > 0 ? t('backups.total', { count: kept.length, size: format.bytes(total) }) : null,
              last ? t('backups.last', { ago: format.ago(last.started_at, now) }) : null,
            ]
              .filter(Boolean)
              .join(' · ')}
          </span>
        </div>
        <button type="button" className={`${SECONDARY} flex items-center gap-2`} disabled={busy} onClick={() => setConfirming(true)}>
          <Database className="size-[12px]" />
          {busy ? t('backups.running') : t('backups.backUpNow')}
        </button>
      </div>
      <Panel className="px-5 py-4">
        {schedule ? <ScheduleEditor key={JSON.stringify(schedule)} schedule={schedule} save={save} /> : <LoadState query={scheduleQuery} />}
      </Panel>
      <Panel>
        {!backups ? (
          <LoadState query={backupsQuery} className="px-5 py-4" />
        ) : backups.length === 0 ? (
          <p className="px-5 py-4 text-muted">{t('backups.none')}</p>
        ) : (
          <ol className="flex flex-col">
            {backups.map((b) => (
              <HubBackupRow key={b.id} backup={b} server={servers.find((s) => s.id === b.server_id)} />
            ))}
          </ol>
        )}
      </Panel>
      {confirming && <BackUpHubDialog onClose={() => setConfirming(false)} />}
    </section>
  )
}

function status(backup: HubBackupSummary): { key: 'running' | 'succeeded' | 'failed'; tone: Tone } {
  if (backup.status === 'running') return { key: 'running', tone: 'encours' }
  if (backup.status === 'failed') return { key: 'failed', tone: 'panne' }
  return { key: 'succeeded', tone: 'ok' }
}

function HubBackupRow({ backup: b, server }: { backup: HubBackupSummary; server: ServerSummary | undefined }) {
  const { t } = useTranslation()
  const format = useFormat()
  const now = useNow(b.status === 'running' ? 1_000 : 30_000)
  const [dialog, setDialog] = useState<'download' | 'delete' | null>(null)
  const { key, tone } = status(b)
  const offline = !server?.online
  const running = b.status === 'running'
  const downloadBlocked = offline || b.status !== 'succeeded' || !b.location
  // A dump on a server removed from hinoko is out of reach: it is only forgotten.
  const deleteBlocked = running || (offline && !!b.location && !!b.server_id)
  const offlineTitle = offline && !!b.location ? t('backups.blocked.serverOffline') : undefined

  return (
    <li className="flex flex-col gap-2 border-t border-line px-5 py-[11px] first:border-t-0">
      <div className="flex min-w-0 items-center gap-3">
        <StatusPill tone={tone} flame>
          {t(`backups.status.${key}`)}
        </StatusPill>
        <span className="flex min-w-0 flex-1 flex-col">
          <span className="flex min-w-0 items-center gap-[5px]">
            <time dateTime={b.started_at} className="truncate" title={b.location ?? undefined}>
              {format.dateTime(b.started_at)}
            </time>
            {b.size !== null && (
              <>
                <span className="text-muted">·</span>
                <span className="shrink-0 font-mono text-[12px]">{format.bytes(b.size)}</span>
              </>
            )}
          </span>
          {b.status === 'failed' && (
            <>
              <span className="line-clamp-2 text-[11px] break-words text-panne" title={b.detail ?? undefined}>
                {b.error ? t(`backups.error.${b.error}`) : t('backups.status.failed')}
              </span>
              {b.detail && (
                <span className="line-clamp-2 font-mono text-[11px] break-words text-panne/80" title={b.detail}>
                  {b.detail}
                </span>
              )}
            </>
          )}
        </span>
        <span className="hidden shrink-0 text-right text-[11px] text-muted sm:block">
          {b.trigger === 'scheduled' ? t('backups.trigger.scheduled') : (b.started_by ?? t('backups.trigger.manual'))} ·{' '}
          <time dateTime={b.started_at} title={format.dateTime(b.started_at)}>
            {format.ago(b.started_at, now)}
          </time>
        </span>
        <span className="flex shrink-0 items-center gap-1">
          <IconButton label={t('common.download')} title={b.status === 'succeeded' ? offlineTitle : undefined} disabled={downloadBlocked} onClick={() => setDialog('download')}>
            <Download className="size-[13px]" />
          </IconButton>
          <IconButton label={t('common.delete')} title={running ? undefined : offlineTitle} disabled={deleteBlocked} onClick={() => setDialog('delete')}>
            <Trash2 className="size-[13px]" />
          </IconButton>
        </span>
      </div>
      {dialog === 'download' && <DownloadDialog kind="hub" backup={b} onClose={() => setDialog(null)} />}
      {dialog === 'delete' && <DeleteHubBackupDialog backup={b} server={server} onClose={() => setDialog(null)} />}
    </li>
  )
}

/** Confirms dumping the hub database now. */
function BackUpHubDialog({ onClose }: { onClose: () => void }) {
  const { t } = useTranslation()
  const errorText = useApiError()
  const start = useStartHubBackup()
  return (
    <Dialog
      title={t('hubBackups.confirmTitle')}
      onClose={onClose}
      className="max-w-[520px]"
      footer={
        <>
          <button type="button" className={SECONDARY} onClick={onClose}>
            {t('common.cancel')}
          </button>
          <button type="button" className={CONFIRM} disabled={start.isPending} onClick={() => start.mutate(undefined, { onSuccess: onClose })}>
            {t('backups.backUp')}
          </button>
        </>
      }
    >
      <div className="flex flex-col gap-3">
        <p>{t('hubBackups.confirmBody')}</p>
        <p className="text-muted">
          {t('hubBackups.secretKey')} <DocsLink section="backUpAndRestore" />
        </p>
        {start.isError && (
          <p role="alert" className="text-panne">
            {errorText(start.error)}
          </p>
        )}
      </div>
    </Dialog>
  )
}

function DeleteHubBackupDialog({ backup, server, onClose }: { backup: HubBackupSummary; server: ServerSummary | undefined; onClose: () => void }) {
  const { t } = useTranslation()
  const format = useFormat()
  const errorText = useApiError()
  const remove = useDeleteHubBackup()
  return (
    <Dialog
      title={t('backups.deleteTitle')}
      onClose={onClose}
      className="max-w-[480px]"
      footer={
        <>
          <button type="button" className={SECONDARY} onClick={onClose}>
            {t('common.cancel')}
          </button>
          <button type="button" className={DANGER} disabled={remove.isPending} onClick={() => remove.mutate(backup.id, { onSuccess: onClose })}>
            {t('common.delete')}
          </button>
        </>
      }
    >
      <div className="flex flex-col gap-3">
        <p>
          {backup.location ? (
            <Trans
              i18nKey="hubBackups.deleteBody"
              values={{ date: format.dateTime(backup.started_at), size: backup.size === null ? '—' : format.bytes(backup.size), server: server?.name ?? '—' }}
              components={{ b: <span className="font-medium text-fg" /> }}
            />
          ) : (
            t('backups.deleteFailedBody')
          )}
        </p>
        {remove.isError && (
          <p role="alert" className="text-panne">
            {errorText(remove.error)}
          </p>
        )}
      </div>
    </Dialog>
  )
}
