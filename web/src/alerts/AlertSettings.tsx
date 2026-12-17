import { type FormEvent, type ReactNode, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useChannels, useCreateChannel, useDeleteChannel, useTestChannel, useUpdateChannel } from '../api/alerts'
import { HttpError } from '../api/auth'
import { useUpdateSettings } from '../api/settings'
import type { AlertSeverity, ChannelKind, NotificationChannel, Settings } from '../api/types'
import { Dialog } from '../components/Dialog'
import { DocsLink } from '../components/DocsLink'
import { Dropdown } from '../components/Dropdown'
import { Field, Note, Outcome, Section } from '../components/FormParts'
import { useApiError } from '../lib/apiError'
import { BUTTON, CONFIRM, DANGER, FIELD, SECONDARY } from '../lib/styles'
import { inRange } from '../lib/range'
import { useErrorText } from '../lib/useErrorText'

/** The bounds of the thresholds, as the hub checks them. */
const OFFLINE_MINUTES = { min: 1, max: 1440 }
const DISK_PERCENT = { min: 50, max: 99 }
const ERROR_PERCENT = { min: 1, max: 99 }
const SCAN_OVERDUE_DAYS = { min: 1, max: 365 }
/** The days of **Scan overdue** shown while it is off. */
const DEFAULT_SCAN_DAYS = 30

const KINDS: ChannelKind[] = ['webhook', 'ntfy', 'discord', 'telegram']
const SEVERITIES: AlertSeverity[] = ['info', 'warning', 'critical']

/** The thresholds of the alerts that have one. */
export function AlertThresholdsSection({ settings }: { settings: Settings }) {
  const { t } = useTranslation()
  const errorText = useErrorText()
  const update = useUpdateSettings()
  const saved = settings.alerts
  const [minutes, setMinutes] = useState(String(saved.offline_minutes))
  const [percent, setPercent] = useState(String(saved.disk_percent))
  const [errors, setErrors] = useState(String(saved.error_percent))
  const [scanDays, setScanDays] = useState(String(saved.scan_overdue_days ?? DEFAULT_SCAN_DAYS))
  const [scanOff, setScanOff] = useState(saved.scan_overdue_days === null)
  const minutesValid = inRange(minutes, OFFLINE_MINUTES)
  const percentValid = inRange(percent, DISK_PERCENT)
  const errorsValid = inRange(errors, ERROR_PERCENT)
  const scanValid = scanOff || inRange(scanDays, SCAN_OVERDUE_DAYS)
  const scanOverdueDays = scanOff ? null : Number(scanDays)
  const changed =
    minutesValid &&
    percentValid &&
    errorsValid &&
    scanValid &&
    (Number(minutes) !== saved.offline_minutes ||
      Number(percent) !== saved.disk_percent ||
      Number(errors) !== saved.error_percent ||
      scanOverdueDays !== saved.scan_overdue_days)

  const submit = (e: FormEvent) => {
    e.preventDefault()
    if (changed)
      update.mutate({
        alerts: { offline_minutes: Number(minutes), disk_percent: Number(percent), error_percent: Number(errors), scan_overdue_days: scanOverdueDays },
      })
  }
  const edit = (set: (value: string) => void) => (e: React.ChangeEvent<HTMLInputElement>) => {
    set(e.target.value)
    update.reset()
  }

  return (
    <Section title={t('settings.alerts.title')} hint={t('settings.alerts.hint')}>
      <form onSubmit={submit} className="flex flex-col gap-3">
        <div className="flex flex-wrap gap-x-6 gap-y-3">
          <Field label={t('settings.alerts.offline')} note={minutes !== '' && !minutesValid && <Note>{t('settings.alerts.range', OFFLINE_MINUTES)}</Note>}>
            <input className={`${FIELD} w-32`} type="number" inputMode="numeric" step={1} {...OFFLINE_MINUTES} value={minutes} onChange={edit(setMinutes)} required />
          </Field>
          <Field label={t('settings.alerts.disk')} note={percent !== '' && !percentValid && <Note>{t('settings.alerts.range', DISK_PERCENT)}</Note>}>
            <input className={`${FIELD} w-32`} type="number" inputMode="numeric" step={1} {...DISK_PERCENT} value={percent} onChange={edit(setPercent)} required />
          </Field>
          <Field label={t('settings.alerts.errors')} note={errors !== '' && !errorsValid && <Note>{t('settings.alerts.range', ERROR_PERCENT)}</Note>}>
            <input className={`${FIELD} w-32`} type="number" inputMode="numeric" step={1} {...ERROR_PERCENT} value={errors} onChange={edit(setErrors)} required />
          </Field>
          <Field label={t('settings.alerts.scan')} note={!scanOff && scanDays !== '' && !scanValid && <Note>{t('settings.alerts.range', SCAN_OVERDUE_DAYS)}</Note>}>
            <div className="flex items-center gap-3">
              <input
                className={`${FIELD} w-32`}
                type="number"
                inputMode="numeric"
                step={1}
                {...SCAN_OVERDUE_DAYS}
                value={scanDays}
                onChange={edit(setScanDays)}
                disabled={scanOff}
                required={!scanOff}
              />
              <label className="flex items-center gap-2 text-[12px]">
                <input
                  type="checkbox"
                  className="accent-braise"
                  checked={scanOff}
                  onChange={(e) => {
                    setScanOff(e.target.checked)
                    update.reset()
                  }}
                />
                {t('settings.alerts.off')}
              </label>
            </div>
          </Field>
        </div>
        <Outcome error={errorText(update.error)} success={update.isSuccess && !changed ? t('profile.saved') : null} />
        <button type="submit" disabled={!changed || update.isPending} className={BUTTON}>
          {t('common.save')}
        </button>
      </form>
    </Section>
  )
}

/** A failed test: what to check, then the words of the hub. */
export function TestFailure({ error, text }: { error: Error | null; text: string }) {
  if (!error) return null
  const words = error instanceof HttpError ? error.detail : error.message
  return (
    <div role="alert">
      <p className="text-[12px] text-panne">{text}</p>
      {words && <p className="mt-[2px] font-mono text-[11px] break-words text-muted">{words}</p>}
    </div>
  )
}

/** A label above a control that is not a form field (a dropdown). */
export function Labeled({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex flex-col gap-1">
      <span aria-hidden="true" className="text-[11px] text-muted">
        {label}
      </span>
      {children}
    </div>
  )
}

function SeverityDropdown({ value, onChange }: { value: AlertSeverity; onChange: (value: AlertSeverity) => void }) {
  const { t } = useTranslation()
  return (
    <Dropdown<AlertSeverity>
      label={t('settings.channels.minSeverity')}
      value={value}
      onChange={onChange}
      options={SEVERITIES.map((s) => ({ value: s, label: t(`settings.channels.min.${s}`) }))}
    />
  )
}

/** The workspace's notification channels: add, test, delete. */
export function ChannelsSection() {
  const { t } = useTranslation()
  const errorText = useErrorText()
  const { data: channels, error } = useChannels()
  const [adding, setAdding] = useState(false)
  const [deleting, setDeleting] = useState<NotificationChannel | null>(null)

  return (
    <Section
      title={t('settings.channels.title')}
      hint={
        <>
          {t('settings.channels.hint')}
          <span className="ms-1">
            <DocsLink section="notificationChannels" />
          </span>
        </>
      }
    >
      {!channels ? (
        <p className="text-muted">{error ? errorText(error) : t('common.loading')}</p>
      ) : channels.length === 0 ? (
        <p className="text-muted">{t('settings.channels.empty')}</p>
      ) : (
        <ul className="flex flex-col divide-y divide-line rounded-md border border-line">
          {channels.map((c) => (
            <ChannelRow key={c.id} channel={c} onDelete={() => setDeleting(c)} />
          ))}
        </ul>
      )}
      <button type="button" className={BUTTON} onClick={() => setAdding(true)}>
        {t('settings.channels.add')}
      </button>
      {adding && <AddChannelDialog onClose={() => setAdding(false)} />}
      {deleting && <DeleteChannelDialog channel={deleting} onClose={() => setDeleting(null)} />}
    </Section>
  )
}

function ChannelRow({ channel, onDelete }: { channel: NotificationChannel; onDelete: () => void }) {
  const { t } = useTranslation()
  const errorText = useErrorText()
  const update = useUpdateChannel(channel.id)
  const test = useTestChannel(channel.id)

  return (
    <li className="flex flex-col gap-2 px-4 py-3">
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
        <div className="min-w-0 flex-1">
          <p className="truncate font-medium">{channel.name}</p>
          <p className="mt-[2px] truncate text-[11px] text-muted">{[t(`settings.channels.kind.${channel.kind}`), channel.target].filter(Boolean).join(' · ')}</p>
        </div>
        <SeverityDropdown value={channel.min_severity} onChange={(min_severity) => update.mutate({ min_severity })} />
        <button type="button" className={SECONDARY} disabled={test.isPending} onClick={() => test.mutate()}>
          {test.isPending ? t('settings.channels.testing') : t('settings.channels.test')}
        </button>
        <button type="button" className={SECONDARY} onClick={onDelete}>
          {t('common.remove')}
        </button>
      </div>
      {test.isSuccess && (
        <p role="status" className="text-[12px] text-ok">
          {t('settings.channels.testSent')}
        </p>
      )}
      <TestFailure error={test.error} text={t('settings.channels.testFailed')} />
      <Outcome error={errorText(update.error)} />
    </li>
  )
}

function AddChannelDialog({ onClose }: { onClose: () => void }) {
  const { t } = useTranslation()
  const apiError = useApiError()
  const create = useCreateChannel()
  const [name, setName] = useState('')
  const [kind, setKind] = useState<ChannelKind>('webhook')
  const [minSeverity, setMinSeverity] = useState<AlertSeverity>('warning')
  const [url, setUrl] = useState('')
  const [token, setToken] = useState('')
  const [chatId, setChatId] = useState('')
  const telegram = kind === 'telegram'
  const invalid = !name.trim() || (telegram ? !token.trim() || !chatId.trim() : !url.trim())

  const submit = (e: FormEvent) => {
    e.preventDefault()
    if (invalid) return
    create.mutate(
      {
        name: name.trim(),
        kind,
        min_severity: minSeverity,
        url: telegram ? undefined : url.trim(),
        token: kind === 'ntfy' || telegram ? token.trim() || undefined : undefined,
        chat_id: telegram ? chatId.trim() : undefined,
      },
      { onSuccess: onClose },
    )
  }

  return (
    <Dialog
      title={t('settings.channels.addTitle')}
      onClose={onClose}
      footer={
        <>
          <button type="button" className={SECONDARY} onClick={onClose}>
            {t('common.cancel')}
          </button>
          <button type="submit" form="add-channel" disabled={invalid || create.isPending} className={CONFIRM}>
            {t('common.add')}
          </button>
        </>
      }
    >
      <form id="add-channel" onSubmit={submit} className="flex flex-col gap-3">
        <Field label={t('common.name')}>
          <input className={FIELD} value={name} onChange={(e) => setName(e.target.value)} maxLength={64} autoComplete="off" required />
        </Field>
        <div className="flex flex-wrap gap-3">
          <Labeled label={t('common.type')}>
            <Dropdown<ChannelKind>
              label={t('common.type')}
              value={kind}
              onChange={(value) => {
                setKind(value)
                create.reset()
              }}
              options={KINDS.map((k) => ({ value: k, label: t(`settings.channels.kind.${k}`) }))}
            />
          </Labeled>
          <Labeled label={t('settings.channels.minSeverity')}>
            <SeverityDropdown value={minSeverity} onChange={setMinSeverity} />
          </Labeled>
        </div>
        {telegram ? (
          <>
            <Field label={t('settings.channels.botToken')}>
              <input className={FIELD} type="password" value={token} onChange={(e) => setToken(e.target.value)} autoComplete="off" spellCheck={false} required />
            </Field>
            <Field label={t('settings.channels.chatId')}>
              <input className={FIELD} value={chatId} onChange={(e) => setChatId(e.target.value)} autoComplete="off" spellCheck={false} required />
            </Field>
          </>
        ) : (
          <Field label={t(`settings.channels.url.${kind}`)}>
            <input
              className={FIELD}
              inputMode="url"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              placeholder={kind === 'ntfy' ? 'https://ntfy.sh/…' : 'https://…'}
              autoComplete="off"
              spellCheck={false}
              required
            />
          </Field>
        )}
        {kind === 'ntfy' && (
          <Field label={t('settings.channels.accessToken')} note={<span className="text-[11px] text-muted">{t('settings.channels.accessTokenNote')}</span>}>
            <input className={FIELD} type="password" value={token} onChange={(e) => setToken(e.target.value)} autoComplete="off" spellCheck={false} />
          </Field>
        )}
        <p className="text-[12px] text-muted">{t('settings.channels.secretNote')}</p>
        <Outcome error={create.error ? apiError(create.error) : null} />
      </form>
    </Dialog>
  )
}

function DeleteChannelDialog({ channel, onClose }: { channel: NotificationChannel; onClose: () => void }) {
  const { t } = useTranslation()
  const errorText = useErrorText()
  const remove = useDeleteChannel()

  return (
    <Dialog
      title={t('settings.channels.removeTitle', { name: channel.name })}
      onClose={onClose}
      footer={
        <>
          <button type="button" className={SECONDARY} onClick={onClose}>
            {t('common.cancel')}
          </button>
          <button type="button" disabled={remove.isPending} className={DANGER} onClick={() => remove.mutate(channel.id, { onSuccess: onClose })}>
            {t('common.remove')}
          </button>
        </>
      }
    >
      <div className="flex flex-col gap-3">
        <p className="text-[12px] text-muted">{t('settings.channels.removeHint')}</p>
        <Outcome error={errorText(remove.error)} />
      </div>
    </Dialog>
  )
}
