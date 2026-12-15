import { Download, RotateCcw, Trash2 } from 'lucide-react'
import { useState } from 'react'
import { Trans, useTranslation } from 'react-i18next'
import { useBackupProgress, useDeleteBackup, useRestoreBackup } from '../api/backups'
import type { BackupSummary, ProjectSummary, ServerSummary } from '../api/types'
import { Dialog } from '../components/Dialog'
import { Panel } from '../components/Panel'
import { StatusPill } from '../components/StatusPill'
import { useApiError } from '../lib/apiError'
import { backupStatus, isRunning } from '../lib/backup'
import { useFormat } from '../lib/format'
import { DANGER, FIELD, SECONDARY } from '../lib/styles'
import { useNow } from '../lib/useNow'
import { DownloadDialog } from './DownloadDialog'

/** A project's backups, newest first, each with its restore and delete actions. */
export function BackupList({ project, server, backups }: { project: ProjectSummary; server: ServerSummary | undefined; backups: BackupSummary[] | undefined }) {
  const { t } = useTranslation()
  const busy = !!backups?.some(isRunning)
  return (
    <Panel>
      {!backups ? (
        <p className="px-5 py-4 text-muted">{t('common.loading')}</p>
      ) : backups.length === 0 ? (
        <p className="px-5 py-4 text-muted">{t('backups.none')}</p>
      ) : (
        <ol className="flex flex-col">
          {backups.map((b) => (
            <BackupRow key={b.id} backup={b} project={project} server={server} busy={busy} />
          ))}
        </ol>
      )}
    </Panel>
  )
}

function BackupRow({ backup: b, project, server, busy }: { backup: BackupSummary; project: ProjectSummary; server: ServerSummary | undefined; busy: boolean }) {
  const { t } = useTranslation()
  const format = useFormat()
  const now = useNow(isRunning(b) ? 1_000 : 30_000)
  const [dialog, setDialog] = useState<'download' | 'restore' | 'delete' | null>(null)
  const status = backupStatus(b)
  const offline = !server?.online
  const restoreBlocked = busy || offline || b.status !== 'succeeded' || project.state !== 'ready'
  const deleteBlocked = busy || (offline && !!b.location)
  const downloadBlocked = offline || b.status !== 'succeeded' || !b.location
  const why = (blocked: boolean) => (!blocked ? undefined : offline ? t('backups.blocked.serverOffline') : busy ? t('backups.blocked.backupRunning') : undefined)

  return (
    <li className="flex flex-col gap-2 border-t border-line px-5 py-[11px] first:border-t-0">
      <div className="flex min-w-0 items-center gap-3">
        <StatusPill tone={status.tone} flame>
          {t(`backups.status.${status.key}`)}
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
          <Details backup={b} />
        </span>
        <span className="hidden shrink-0 text-right text-[11px] text-muted sm:block">
          {b.trigger === 'scheduled' ? t('backups.trigger.scheduled') : (b.started_by ?? t('backups.trigger.manual'))} ·{' '}
          <time dateTime={b.started_at} title={format.dateTime(b.started_at)}>
            {format.ago(b.started_at, now)}
          </time>
        </span>
        <span className="flex shrink-0 items-center gap-1">
          <IconButton
            label={t('common.download')}
            title={offline && b.status === 'succeeded' ? t('backups.blocked.serverOffline') : undefined}
            disabled={downloadBlocked}
            onClick={() => setDialog('download')}
          >
            <Download className="size-[13px]" />
          </IconButton>
          <IconButton label={t('backups.restore')} title={why(restoreBlocked)} disabled={restoreBlocked} onClick={() => setDialog('restore')}>
            <RotateCcw className="size-[13px]" />
          </IconButton>
          <IconButton label={t('common.delete')} title={why(deleteBlocked)} disabled={deleteBlocked} onClick={() => setDialog('delete')}>
            <Trash2 className="size-[13px]" />
          </IconButton>
        </span>
      </div>
      {isRunning(b) && <Progress backup={b} />}
      {dialog === 'download' && <DownloadDialog kind="project" backup={b} onClose={() => setDialog(null)} />}
      {dialog === 'restore' && <RestoreDialog backup={b} project={project} server={server} onClose={() => setDialog(null)} />}
      {dialog === 'delete' && <DeleteDialog backup={b} server={server} onClose={() => setDialog(null)} />}
    </li>
  )
}

export function IconButton({ label, title, disabled, onClick, children }: { label: string; title?: string; disabled: boolean; onClick: () => void; children: React.ReactNode }) {
  return (
    <button
      type="button"
      aria-label={label}
      title={title ?? label}
      disabled={disabled}
      onClick={onClick}
      className="grid size-7 place-items-center rounded-md text-muted transition-colors hover:bg-[#23252c] hover:text-fg disabled:cursor-default disabled:opacity-40 disabled:hover:bg-transparent disabled:hover:text-muted"
    >
      {children}
    </button>
  )
}

/** What the backup holds, why it failed, and how its last restore went. */
function Details({ backup: b }: { backup: BackupSummary }) {
  const { t } = useTranslation()
  const format = useFormat()
  const now = useNow(30_000)
  const lines: { text: string; tone?: string; title?: string }[] = []
  if (b.status === 'failed') {
    lines.push({ text: b.error ? t(`backups.error.${b.error}`) : t('backups.status.failed'), tone: 'text-panne', title: b.detail ?? undefined })
    if (b.detail) lines.push({ text: b.detail, tone: 'font-mono text-panne/80', title: b.detail })
  } else if (b.status === 'succeeded') {
    const content = b.folder_only
      ? t(`backups.folderOnly.${b.folder_only}`)
      : b.volumes.length > 0
        ? t('backups.content.withVolumes', { count: b.volumes.length })
        : t('common.folder')
    lines.push({ text: content, title: b.volumes.length > 0 ? b.volumes.join(', ') : (b.detail ?? undefined) })
  }
  const r = b.restore
  if (r?.status === 'succeeded' && r.finished_at)
    lines.push({ text: t('backups.restored', { ago: format.ago(r.finished_at, now), user: r.started_by ?? '—' }), title: format.dateTime(r.finished_at) })
  if (r?.status === 'failed')
    lines.push({ text: t('backups.restoreFailed', { reason: r.error ? t(`backups.error.${r.error}`) : '' }).trimEnd(), tone: 'text-panne', title: r.detail ?? undefined })
  return lines.map((l, i) => (
    <span key={i} className={`line-clamp-2 text-[11px] break-words ${l.tone ?? 'text-muted'}`} title={l.title}>
      {l.text}
    </span>
  ))
}

function Progress({ backup }: { backup: BackupSummary }) {
  const { t } = useTranslation()
  const format = useFormat()
  const progress = useBackupProgress(backup.id)
  const restoring = backup.restore?.status === 'running'
  const share = progress && progress.total > 0 ? Math.min(1, progress.done / progress.total) : null
  const counted = progress && (progress.step === 'folder' || progress.step === 'volumes')
  // A backup only archives: stopping, replacing and starting the containers are steps of a restore.
  const step =
    progress &&
    (progress.step === 'folder' || progress.step === 'volumes'
      ? t(`backups.step.${restoring ? 'restore' : 'backup'}.${progress.step}`)
      : t(`backups.step.restore.${progress.step}`))
  return (
    <div className="flex flex-col gap-[6px] pl-1">
      <div className="h-[3px] overflow-hidden rounded-full bg-line" role="progressbar" aria-valuemin={0} aria-valuemax={100} aria-valuenow={share === null ? undefined : Math.round(share * 100)}>
        <div className={`h-full rounded-full bg-encours transition-[width] duration-500 ${share === null ? 'w-1/3 animate-pulse' : ''}`} style={share === null ? undefined : { width: `${share * 100}%` }} />
      </div>
      <span className="text-[11px] text-muted">
        {step || (restoring ? t('backups.step.restoreStarting') : t('backups.step.starting'))}
        {counted && progress.total > 0 && ` · ${t('backups.progress', { done: format.bytes(progress.done), total: format.bytes(progress.total) })}`}
      </span>
    </div>
  )
}

/** Puts the project back as it was in the backup, once its name is typed. */
function RestoreDialog({ backup, project, server, onClose }: { backup: BackupSummary; project: ProjectSummary; server: ServerSummary | undefined; onClose: () => void }) {
  const { t } = useTranslation()
  const format = useFormat()
  const errorText = useApiError()
  const restore = useRestoreBackup()
  const [typed, setTyped] = useState('')
  const matches = typed.trim() === project.name
  return (
    <Dialog
      title={t('backups.restoreTitle', { name: project.name })}
      onClose={onClose}
      className="max-w-[520px]"
      footer={
        <>
          <button type="button" className={SECONDARY} onClick={onClose}>
            {t('common.cancel')}
          </button>
          <button
            type="submit"
            form="restore-backup"
            className={DANGER}
            disabled={!matches || restore.isPending}
          >
            {t('backups.restore')}
          </button>
        </>
      }
    >
      <form
        id="restore-backup"
        className="flex flex-col gap-3"
        onSubmit={(e) => {
          e.preventDefault()
          if (matches) restore.mutate({ id: backup.id, confirm: typed.trim() }, { onSuccess: onClose })
        }}
      >
        <p>
          <Trans
            i18nKey="backups.restoreBody"
            values={{ path: project.path, server: server?.name ?? '', date: format.dateTime(backup.started_at) }}
            components={{ b: <span className="font-medium text-fg" />, code: <code className="font-mono text-[11.5px]" /> }}
          />
        </p>
        {backup.volumes.length > 0 && (
          <p>
            <Trans
              i18nKey="backups.restoreVolumes"
              values={{ volumes: backup.volumes.join(', ') }}
              components={{ code: <code className="font-mono text-[11.5px]" /> }}
            />
          </p>
        )}
        {!project.builtin && <p className="text-muted">{t('backups.restoreContainers')}</p>}
        <label className="flex flex-col gap-2">
          <span>
            <Trans i18nKey="backups.restoreConfirm" values={{ name: project.name }} components={{ b: <span className="font-medium text-fg" /> }} />
          </span>
          <input className={FIELD} value={typed} onChange={(e) => setTyped(e.target.value)} autoComplete="off" spellCheck={false} />
        </label>
        {restore.isError && (
          <p role="alert" className="text-panne">
            {errorText(restore.error)}
          </p>
        )}
      </form>
    </Dialog>
  )
}

function DeleteDialog({ backup, server, onClose }: { backup: BackupSummary; server: ServerSummary | undefined; onClose: () => void }) {
  const { t } = useTranslation()
  const format = useFormat()
  const errorText = useApiError()
  const remove = useDeleteBackup()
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
              i18nKey="backups.deleteBody"
              values={{ date: format.dateTime(backup.started_at), size: backup.size === null ? '—' : format.bytes(backup.size), server: server?.name ?? '' }}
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
