import { type FormEvent, type ReactNode, useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { HttpError } from '../api/auth'
import { useChangePassword, useDeleteAccount, useProfile, useRevokeSessions, useSessions, useUpdateProfile } from '../api/me'
import type { DateFormat, Preferences, Profile, TimeFormat } from '../api/types'
import { Dropdown } from '../components/Dropdown'
import { HubError } from '../components/HubError'
import { LanguageSelect } from '../components/LanguageSelect'
import { Panel } from '../components/Panel'
import { dateTimeFormats, useFormat } from '../lib/format'
import { useNow } from '../lib/useNow'

const MIN_PASSWORD = 8

const FIELD = 'rounded-md border border-line bg-bg px-3 py-2 text-fg outline-none transition-colors focus:border-braise'
const BUTTON =
  'self-start rounded-md bg-braise px-3 py-2 font-medium text-bg transition-opacity disabled:cursor-default disabled:opacity-50'
const SECONDARY =
  'shrink-0 rounded-md border border-line px-3 py-[6px] text-[12px] transition-colors hover:bg-[#23252c] disabled:cursor-default disabled:opacity-50'

export function ProfilePage() {
  const { t } = useTranslation()
  const { data: profile, isError, isFetching, refetch } = useProfile()

  if (isError && !profile) return <HubError onRetry={() => void refetch()} retrying={isFetching} />
  if (!profile) return <p className="px-4 py-10 text-muted sm:px-6 lg:px-9">{t('common.loading')}</p>

  return (
    <div className="flex flex-col gap-6 px-4 pt-7 pb-10 sm:px-6 lg:px-9 lg:pt-9">
      <h1 className="text-[26px] leading-[1.3] font-semibold">{t('nav.profile')}</h1>
      <AccountSection profile={profile} />
      <PreferencesSection preferences={profile.preferences} />
      <PasswordSection />
      <SessionsSection />
      <DeleteSection profile={profile} />
    </div>
  )
}

function Section({ title, hint, danger, children }: { title: string; hint?: string; danger?: boolean; children: ReactNode }) {
  return (
    <Panel className={`flex max-w-[720px] flex-col gap-4 px-5 py-5 ${danger ? 'border-panne/40' : ''}`}>
      <div>
        <h2 className={`text-[14px] font-medium ${danger ? 'text-panne' : ''}`}>{title}</h2>
        {hint && <p className="mt-1 text-[12px] text-muted">{hint}</p>}
      </div>
      {children}
    </Panel>
  )
}

function Field({ label, children, note }: { label: string; children: ReactNode; note?: ReactNode }) {
  return (
    <label className="flex max-w-[360px] flex-col gap-1">
      <span className="text-[11px] text-muted">{label}</span>
      {children}
      {note}
    </label>
  )
}

const Note = ({ children }: { children: ReactNode }) => <span className="text-[11px] text-attention">{children}</span>

/** Result of the last submission: an error, or a confirmation. */
function Outcome({ error, success }: { error?: string | null; success?: string | null }) {
  if (error)
    return (
      <p role="alert" className="text-[12px] text-panne">
        {error}
      </p>
    )
  if (success)
    return (
      <p role="status" className="text-[12px] text-ok">
        {success}
      </p>
    )
  return null
}

/** The message for a failed request: by HTTP status, else a generic one with the hub's message. */
function useErrorText() {
  const { t } = useTranslation()
  return (error: Error | null, byStatus: Partial<Record<number, string>> = {}) => {
    if (!error) return null
    const status = error instanceof HttpError ? error.status : 0
    if (status === 429) return t('profile.errors.tooMany')
    return byStatus[status] ?? t('profile.errors.generic', { message: error.message })
  }
}

function AccountSection({ profile }: { profile: Profile }) {
  const { t } = useTranslation()
  const format = useFormat()
  const errorText = useErrorText()
  const update = useUpdateProfile()
  const [username, setUsername] = useState(profile.username)
  const changed = username.trim() !== profile.username

  const submit = (e: FormEvent) => {
    e.preventDefault()
    if (changed && username.trim()) update.mutate({ username: username.trim() })
  }

  return (
    <Section title={t('profile.account.title')} hint={t('profile.account.memberSince', { date: format.date(profile.created_at) })}>
      <form onSubmit={submit} className="flex flex-col gap-3">
        <Field label={t('auth.username')}>
          <input
            className={FIELD}
            value={username}
            onChange={(e) => {
              setUsername(e.target.value)
              update.reset()
            }}
            autoComplete="username"
            required
          />
        </Field>
        <Outcome
          error={errorText(update.error, { 409: t('profile.account.taken'), 400: t('profile.account.invalid') })}
          success={update.isSuccess && !changed ? t('profile.saved') : null}
        />
        <button type="submit" disabled={!changed || !username.trim() || update.isPending} className={BUTTON}>
          {t('profile.save')}
        </button>
      </form>
    </Section>
  )
}

const AUTO = 'auto'
const DATE_FORMATS: DateFormat[] = ['dmy', 'mdy', 'ymd']
const TIME_FORMATS: TimeFormat[] = ['h24', 'h12']
/** Shown in the format choices: a day above 12 and an afternoon hour tell the orders and clocks apart. */
const SAMPLE = new Date('2026-01-31T15:45:00Z')
const SETTING = 'w-full rounded-md border border-line bg-bg px-3 py-2 text-left'

/** Every IANA zone the browser knows, UTC first, with its offset today. */
function timeZones() {
  const today = new Date()
  const zones = ['UTC', ...Intl.supportedValuesOf('timeZone').filter((z) => z !== 'UTC')]
  return zones.map((zone) => {
    const offset =
      new Intl.DateTimeFormat('en', { timeZone: zone, timeZoneName: 'shortOffset' })
        .formatToParts(today)
        .find((p) => p.type === 'timeZoneName')
        ?.value.replace('GMT', 'UTC') ?? ''
    return { zone, label: zone.replaceAll('_', ' '), offset }
  })
}

function Setting({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex min-w-0 flex-col gap-1">
      <span className="text-[11px] text-muted">{label}</span>
      {children}
    </div>
  )
}

function PreferencesSection({ preferences }: { preferences: Preferences }) {
  const { t, i18n } = useTranslation()
  const format = useFormat()
  const errorText = useErrorText()
  const save = useUpdateProfile()
  const now = useNow(30_000)
  const locale = i18n.resolvedLanguage ?? 'en'
  const zones = useMemo(() => timeZones(), [])
  const browserZone = Intl.DateTimeFormat().resolvedOptions().timeZone
  // Examples in UTC, so they show the same sample whatever the chosen zone.
  const sample = (prefs: Partial<Omit<Preferences, 'locale'>>) =>
    dateTimeFormats(locale, { time_zone: 'UTC', date_format: null, time_format: null, ...prefs })

  return (
    <Section title={t('profile.preferences.title')} hint={t('profile.preferences.hint')}>
      <div className="grid max-w-[560px] gap-4 sm:grid-cols-2">
        <Setting label={t('language.label')}>
          <LanguageSelect className={SETTING} />
        </Setting>
        <Setting label={t('profile.preferences.timeZone')}>
          <Dropdown<string>
            label={t('profile.preferences.timeZone')}
            value={preferences.time_zone ?? AUTO}
            onChange={(v) => save.mutate({ time_zone: v === AUTO ? null : v })}
            options={[
              { value: AUTO, label: t('profile.preferences.browserZone', { zone: browserZone.replaceAll('_', ' ') }) },
              ...zones.map((z) => ({
                value: z.zone,
                label: z.label,
                hint: <span className="shrink-0 text-[11px] text-muted tabular-nums">{z.offset}</span>,
              })),
            ]}
            className={SETTING}
            panelClassName="max-h-72"
          />
        </Setting>
        <Setting label={t('profile.preferences.dateFormat')}>
          <Dropdown<DateFormat | typeof AUTO>
            label={t('profile.preferences.dateFormat')}
            value={preferences.date_format ?? AUTO}
            onChange={(v) => save.mutate({ date_format: v === AUTO ? null : v })}
            options={[
              { value: AUTO, label: t('profile.preferences.byLanguage', { example: sample({}).date(SAMPLE) }) },
              ...DATE_FORMATS.map((f) => ({ value: f, label: sample({ date_format: f }).date(SAMPLE) })),
            ]}
            className={SETTING}
          />
        </Setting>
        <Setting label={t('profile.preferences.timeFormat')}>
          <Dropdown<TimeFormat | typeof AUTO>
            label={t('profile.preferences.timeFormat')}
            value={preferences.time_format ?? AUTO}
            onChange={(v) => save.mutate({ time_format: v === AUTO ? null : v })}
            options={[
              { value: AUTO, label: t('profile.preferences.byLanguage', { example: sample({}).time(SAMPLE) }) },
              ...TIME_FORMATS.map((f) => ({
                value: f,
                label: t(`profile.preferences.${f}`, { example: sample({ time_format: f }).time(SAMPLE) }),
              })),
            ]}
            className={SETTING}
          />
        </Setting>
      </div>
      <p className="text-[12px] text-muted">{t('profile.preferences.preview', { value: format.dateTime(now) })}</p>
      <Outcome error={errorText(save.error)} />
    </Section>
  )
}

function PasswordSection() {
  const { t } = useTranslation()
  const errorText = useErrorText()
  const change = useChangePassword()
  const [current, setCurrent] = useState('')
  const [next, setNext] = useState('')
  const [confirm, setConfirm] = useState('')

  const tooShort = next !== '' && next.length < MIN_PASSWORD
  const mismatch = confirm !== '' && confirm !== next
  const invalid = !current || !next || !confirm || tooShort || mismatch

  const submit = (e: FormEvent) => {
    e.preventDefault()
    if (invalid) return
    change.mutate(
      { current_password: current, new_password: next },
      {
        onSuccess: () => {
          setCurrent('')
          setNext('')
          setConfirm('')
        },
      },
    )
  }

  return (
    <Section title={t('profile.password.title')} hint={t('profile.password.hint')}>
      <form onSubmit={submit} className="flex flex-col gap-3">
        {/* Lets password managers tie the new password to the account. */}
        <input type="text" autoComplete="username" hidden readOnly />
        <Field label={t('profile.password.current')}>
          <input className={FIELD} type="password" value={current} onChange={(e) => setCurrent(e.target.value)} autoComplete="current-password" required />
        </Field>
        <Field label={t('profile.password.new')} note={tooShort && <Note>{t('auth.minLength', { count: MIN_PASSWORD })}</Note>}>
          <input className={FIELD} type="password" value={next} onChange={(e) => setNext(e.target.value)} autoComplete="new-password" required />
        </Field>
        <Field label={t('profile.password.confirm')} note={mismatch && <Note>{t('auth.mismatch')}</Note>}>
          <input className={FIELD} type="password" value={confirm} onChange={(e) => setConfirm(e.target.value)} autoComplete="new-password" required />
        </Field>
        <Outcome
          error={errorText(change.error, { 403: t('profile.errors.wrongPassword') })}
          success={change.isSuccess ? t('profile.password.changed') : null}
        />
        <button type="submit" disabled={invalid || change.isPending} className={BUTTON}>
          {t('profile.password.submit')}
        </button>
      </form>
    </Section>
  )
}

function SessionsSection() {
  const { t } = useTranslation()
  const format = useFormat()
  const errorText = useErrorText()
  const now = useNow(30_000)
  const { data: sessions, error } = useSessions()
  const revoke = useRevokeSessions()
  const others = sessions?.filter((s) => !s.current).length ?? 0

  return (
    <Section title={t('profile.sessions.title')} hint={t('profile.sessions.hint')}>
      {!sessions ? (
        <p className="text-muted">{error ? errorText(error) : t('common.loading')}</p>
      ) : (
        <ul className="flex flex-col divide-y divide-line rounded-md border border-line">
          {sessions.map((s) => (
            <li key={s.id} className="flex flex-wrap items-center gap-x-4 gap-y-2 px-4 py-3">
              <div className="min-w-0 flex-1">
                <p className="flex flex-wrap items-center gap-2 font-medium">
                  <span className="truncate">{s.device ?? t('profile.sessions.unknownDevice')}</span>
                  {s.current && (
                    <span className="rounded-md bg-ok/12 px-2 py-[2px] text-[11px] font-medium text-ok">{t('profile.sessions.thisDevice')}</span>
                  )}
                </p>
                <p className="mt-[2px] text-[11px] text-muted">
                  {t('profile.sessions.details', {
                    created: format.dateTime(s.created_at),
                    seen: format.ago(s.last_seen_at, now),
                    expires: format.date(s.expires_at),
                  })}
                </p>
              </div>
              {!s.current && (
                <button type="button" className={SECONDARY} disabled={revoke.isPending} onClick={() => revoke.mutate(s.id)}>
                  {t('profile.sessions.signOut')}
                </button>
              )}
            </li>
          ))}
        </ul>
      )}
      <Outcome error={errorText(revoke.error)} />
      {others > 0 && (
        <button type="button" className={`${SECONDARY} self-start`} disabled={revoke.isPending} onClick={() => revoke.mutate(undefined)}>
          {t('profile.sessions.signOutOthers')}
        </button>
      )}
    </Section>
  )
}

function DeleteSection({ profile }: { profile: Profile }) {
  const { t } = useTranslation()
  const errorText = useErrorText()
  const remove = useDeleteAccount()
  const [password, setPassword] = useState('')
  const [typed, setTyped] = useState('')
  const confirmed = typed.trim() === profile.username

  const submit = (e: FormEvent) => {
    e.preventDefault()
    if (confirmed && password) remove.mutate({ password, username: typed.trim() })
  }

  return (
    <Section title={t('profile.delete.title')} hint={t('profile.delete.hint')} danger>
      {profile.last_account ? (
        <p role="note" className="max-w-[60ch] text-[12px] text-attention">
          {t('profile.delete.lastAccount')}
        </p>
      ) : (
        <form onSubmit={submit} className="flex flex-col gap-3">
          <Field label={t('auth.password')}>
            <input className={FIELD} type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" required />
          </Field>
          <Field label={t('profile.delete.confirm', { username: profile.username })}>
            <input className={FIELD} value={typed} onChange={(e) => setTyped(e.target.value)} autoComplete="off" spellCheck={false} required />
          </Field>
          <Outcome
            error={errorText(remove.error, {
              403: t('profile.errors.wrongPassword'),
              409: t('profile.delete.lastAccount'),
              400: t('profile.delete.mismatch'),
            })}
          />
          <button
            type="submit"
            disabled={!confirmed || !password || remove.isPending}
            className="self-start rounded-md bg-panne px-3 py-2 font-medium text-bg transition-opacity disabled:cursor-default disabled:opacity-50"
          >
            {t('profile.delete.submit')}
          </button>
        </form>
      )}
    </Section>
  )
}
