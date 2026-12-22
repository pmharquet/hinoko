import type { UseMutationResult } from '@tanstack/react-query'
import { Database } from 'lucide-react'
import { useEffect, useState } from 'react'
import { Trans, useTranslation } from 'react-i18next'
import { useBackups, useBackupSchedules, useSetBackupSchedule, useStartBackup } from '../api/backups'
import type { BackupFrequency, BackupScheduleUpdate, HubBackupSchedule, ProjectSummary, ServerSummary } from '../api/types'
import { Dialog } from '../components/Dialog'
import { DocsLink } from '../components/DocsLink'
import { Dropdown } from '../components/Dropdown'
import { LoadState } from '../components/LoadState'
import { Panel } from '../components/Panel'
import { useApiError } from '../lib/apiError'
import { backupBlock, isRunning } from '../lib/backup'
import { useFormat, usePreferences } from '../lib/format'
import { HALF_HOURS, NO_SCHEDULE, shiftSlot } from '../lib/schedule'
import { BUTTON, FIELD, SECONDARY } from '../lib/styles'
import { BackupList } from './BackupList'

/** Backing the project up: now, on a schedule, and its backups. */
export function BackupPanel({
  project,
  server,
  confirmOnMount,
  onConfirmed,
}: {
  project: ProjectSummary
  server: ServerSummary | undefined
  /** Open the "back up now" confirmation on arrival (when it can run); `onConfirmed` is called once it was handled. */
  confirmOnMount?: boolean
  onConfirmed?: () => void
}) {
  const { t } = useTranslation()
  const backupsQuery = useBackups()
  const schedulesQuery = useBackupSchedules()
  const backups = backupsQuery.data?.filter((b) => b.project_id === project.id)
  const busy = !!backups?.some(isRunning)
  const blocked = backupBlock(project, server, busy)
  const [confirming, setConfirming] = useState(false)
  // Asked from the palette: shown once the backups are known, dropped if it cannot run.
  const asked = !!confirmOnMount && !!backups && !blocked
  useEffect(() => {
    if (confirmOnMount && backups && blocked) onConfirmed?.()
  }, [confirmOnMount, backups, blocked, onConfirmed])
  const close = () => {
    setConfirming(false)
    if (confirmOnMount) onConfirmed?.()
  }
  const schedule = schedulesQuery.data?.find((s) => s.project_id === project.id)
  const save = useSetBackupSchedule(project.id)

  return (
    <section className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
        <h2 className="text-[14px] font-medium">{t('nav.backups')}</h2>
        <span className="flex-1" />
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
      <Panel className="px-5 py-4">
        {schedulesQuery.data ? <ScheduleEditor key={JSON.stringify(schedule)} schedule={schedule} save={save} /> : <LoadState query={schedulesQuery} />}
      </Panel>
      <div className="flex flex-col gap-3">
        <h3 className="text-[12px] text-muted uppercase">{t('backups.history')}</h3>
        {backups ? (
          <BackupList project={project} server={server} backups={backups} />
        ) : (
          <Panel>
            <LoadState query={backupsQuery} className="px-5 py-4" />
          </Panel>
        )}
      </div>
      {(confirming || asked) && <BackUpDialog project={project} server={server} onClose={close} />}
    </section>
  )
}

/** Confirms taking a backup now. */
export function BackUpDialog({ project, server, onClose }: { project: ProjectSummary; server: ServerSummary | undefined; onClose: () => void }) {
  const { t } = useTranslation()
  const errorText = useApiError()
  const start = useStartBackup(project.id)
  return (
    <Dialog
      title={t('backups.confirmTitle', { name: project.name })}
      onClose={onClose}
      className="max-w-[520px]"
      footer={
        <>
          <button type="button" className={SECONDARY} onClick={onClose}>
            {t('common.cancel')}
          </button>
          <button type="button" className={`${BUTTON} py-[6px] text-[12px]`} disabled={start.isPending} onClick={() => start.mutate(undefined, { onSuccess: onClose })}>
            {t('backups.backUp')}
          </button>
        </>
      }
    >
      <div className="flex flex-col gap-3">
        <p>
          <Trans
            i18nKey={project.builtin ? 'backups.confirmBuiltin' : 'backups.confirmBody'}
            values={{ path: project.path, server: server?.name ?? '' }}
            components={{ b: <span className="font-medium text-fg" />, code: <code className="font-mono text-[11.5px]" /> }}
          />
        </p>
        <p className="text-muted">
          {t('backups.confirmWhere')} <DocsLink section="backups" />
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

/** A backup schedule, a project's or the hub database's, edited in the account's time zone and saved in UTC. */
export function ScheduleEditor({
  schedule,
  save,
}: {
  schedule: HubBackupSchedule | undefined
  save: UseMutationResult<unknown, Error, BackupScheduleUpdate>
}) {
  const { t } = useTranslation()
  const format = useFormat()
  const errorText = useApiError()
  const prefs = usePreferences()
  const saved = schedule ?? NO_SCHEDULE
  // The offset at the next run, so the time shown is the one it runs at.
  const offset = format.zoneOffset(schedule?.next_run ?? undefined)
  const local = shiftSlot(saved, offset)
  const [frequency, setFrequency] = useState<BackupFrequency>(saved.frequency)
  const [weekday, setWeekday] = useState(local.weekday)
  const [minute, setMinute] = useState(local.minute)
  const [keep, setKeep] = useState(String(saved.keep))
  const keepValue = Number(keep)
  const keepValid = Number.isInteger(keepValue) && keepValue >= 1 && keepValue <= 100
  const changed = frequency !== saved.frequency || (frequency !== 'off' && (minute !== local.minute || (frequency === 'weekly' && weekday !== local.weekday) || keepValue !== saved.keep))
  const zone = prefs?.time_zone ?? Intl.DateTimeFormat().resolvedOptions().timeZone
  const times = HALF_HOURS.includes(minute) ? HALF_HOURS : [...HALF_HOURS, minute].sort((a, b) => a - b)

  const submit = () => {
    const utc = shiftSlot({ weekday, minute }, -format.zoneOffset())
    save.mutate({ frequency, minute: utc.minute, weekday: frequency === 'weekly' ? utc.weekday : 0, keep: keepValue })
  }
  const reset = () => {
    setFrequency(saved.frequency)
    setWeekday(local.weekday)
    setMinute(local.minute)
    setKeep(String(saved.keep))
  }

  return (
    <form
      className="flex flex-col gap-3"
      onSubmit={(e) => {
        e.preventDefault()
        if (changed && keepValid) submit()
      }}
    >
      <div className="flex flex-wrap items-end gap-3">
        <Field label={t('backups.schedule.frequency')}>
          <Dropdown<BackupFrequency>
            label={t('backups.schedule.frequency')}
            value={frequency}
            onChange={setFrequency}
            options={(['off', 'daily', 'weekly'] as const).map((f) => ({ value: f, label: t(`backups.frequency.${f}`) }))}
          />
        </Field>
        {frequency === 'weekly' && (
          <Field label={t('backups.schedule.day')}>
            <Dropdown
              label={t('backups.schedule.day')}
              value={String(weekday)}
              onChange={(v) => setWeekday(Number(v))}
              options={Array.from({ length: 7 }, (_, i) => ({ value: String(i), label: format.weekday(i) }))}
            />
          </Field>
        )}
        {frequency !== 'off' && (
          <>
            <Field label={t('backups.schedule.time')}>
              <Dropdown
                label={t('backups.schedule.time')}
                value={String(minute)}
                onChange={(v) => setMinute(Number(v))}
                options={times.map((m) => ({ value: String(m), label: format.timeOfDay(m) }))}
                panelClassName="max-h-[260px] overflow-y-auto"
              />
            </Field>
            <Field label={t('backups.schedule.keep')}>
              <input
                type="number"
                min={1}
                max={100}
                inputMode="numeric"
                aria-label={t('backups.schedule.keep')}
                className={`${FIELD} w-[84px] py-[6px] ${keepValid ? '' : 'border-panne'}`}
                value={keep}
                onChange={(e) => setKeep(e.target.value)}
              />
            </Field>
          </>
        )}
        {changed && (
          <span className="flex items-center gap-2">
            <button type="submit" className={`${BUTTON} py-[6px] text-[12px]`} disabled={!keepValid || save.isPending}>
              {t('backups.schedule.save')}
            </button>
            <button type="button" className={SECONDARY} onClick={reset}>
              {t('common.cancel')}
            </button>
          </span>
        )}
      </div>
      <div className="flex flex-col gap-1 text-[11.5px] text-muted">
        <p>{frequency === 'off' ? t('backups.schedule.offHelp') : t('backups.schedule.help', { zone, count: keepValid ? keepValue : saved.keep })}</p>
        {!changed && schedule?.next_run && <p className="text-fg">{t('backups.schedule.next', { date: format.dateTime(schedule.next_run) })}</p>}
      </div>
      {save.isError && (
        <p role="alert" className="text-panne">
          {errorText(save.error)}
        </p>
      )}
    </form>
  )
}

function Field({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex flex-col gap-[6px]">
      <span aria-hidden="true" className="text-[11px] text-muted">
        {label}
      </span>
      {children}
    </div>
  )
}
