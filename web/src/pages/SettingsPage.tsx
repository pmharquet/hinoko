import { type FormEvent, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { AiSection } from '../ai/AiSettings'
import { PresetsSection } from '../ai/PresetsSection'
import { AlertThresholdsSection, ChannelsSection } from '../alerts/AlertSettings'
import { HttpError } from '../api/auth'
import { useAbout, useCreateMember, useDeleteMember, useMembers, useSettings, useUpdateSettings } from '../api/settings'
import type { Member, MemberAccess, Settings } from '../api/types'
import { AccessButton, AccessFields, MemberProjects, RoleChip } from '../accounts/AccountAccess'
import { Dialog } from '../components/Dialog'
import { DocsLink } from '../components/DocsLink'
import { Field, Note, Outcome, Section } from '../components/FormParts'
import { HubError } from '../components/HubError'
import { useFormat } from '../lib/format'
import { useErrorText } from '../lib/useErrorText'
import { BUTTON, DANGER, FIELD, SECONDARY } from '../lib/styles'
import { useNow } from '../lib/useNow'
import { ResetTwoFactorButton, TwoFactorChip } from '../twofactor/MemberTwoFactor'

const MIN_PASSWORD = 8

export function SettingsPage() {
  const { t } = useTranslation()
  const { data: settings, isError, isFetching, refetch } = useSettings()

  if (isError && !settings) return <HubError onRetry={() => void refetch()} retrying={isFetching} />
  if (!settings) return <p className="px-4 py-10 text-muted sm:px-6 lg:px-9">{t('common.loading')}</p>

  return (
    <div className="flex flex-col gap-6 px-4 pt-7 pb-10 sm:px-6 lg:px-9 lg:pt-9">
      <h1 className="text-[26px] leading-[1.3] font-semibold">{t('nav.settings')}</h1>
      <WorkspaceSection settings={settings} />
      <MembersSection />
      <AlertThresholdsSection settings={settings} />
      <ChannelsSection />
      <AiSection />
      <PresetsSection />
      <DataSection settings={settings} />
      <AboutSection />
    </div>
  )
}

function WorkspaceSection({ settings }: { settings: Settings }) {
  const { t } = useTranslation()
  const errorText = useErrorText()
  const update = useUpdateSettings()
  const saved = settings.workspace_name ?? ''
  const [name, setName] = useState(saved)
  const changed = name.trim() !== saved

  const submit = (e: FormEvent) => {
    e.preventDefault()
    if (changed) update.mutate({ workspace_name: name.trim() || null })
  }

  return (
    <Section title={t('shell.workspace')} hint={t('settings.workspace.hint')}>
      <form onSubmit={submit} className="flex flex-col gap-3">
        <Field label={t('common.name')}>
          <input
            className={FIELD}
            value={name}
            onChange={(e) => {
              setName(e.target.value)
              update.reset()
            }}
            placeholder={t('shell.workspace')}
            maxLength={64}
            autoComplete="off"
          />
        </Field>
        <Outcome
          error={errorText(update.error, { 400: t('settings.workspace.invalid') })}
          success={update.isSuccess && !changed ? t('profile.saved') : null}
        />
        <button type="submit" disabled={!changed || update.isPending} className={BUTTON}>
          {t('common.save')}
        </button>
      </form>
    </Section>
  )
}

function MembersSection() {
  const { t } = useTranslation()
  const format = useFormat()
  const now = useNow(30_000)
  const errorText = useErrorText()
  const { data: members, error } = useMembers()
  const [adding, setAdding] = useState(false)
  const [removing, setRemoving] = useState<Member | null>(null)

  return (
    <Section
      title={t('settings.members.title')}
      hint={
        <>
          {t('settings.members.hint')} <DocsLink section="accounts" />
        </>
      }
    >
      {!members ? (
        <p className="text-muted">{error ? errorText(error) : t('common.loading')}</p>
      ) : (
        <ul className="flex flex-col divide-y divide-line rounded-md border border-line">
          {members.map((m) => (
            <li key={m.id} className="flex flex-wrap items-center gap-x-4 gap-y-2 px-4 py-3">
              <div className="min-w-0 flex-1">
                <p className="flex flex-wrap items-center gap-2 font-medium">
                  <span className="truncate">{m.username}</span>
                  {m.current && (
                    <span className="rounded-md bg-ok/12 px-2 py-[2px] text-[11px] font-medium text-ok">{t('settings.members.you')}</span>
                  )}
                  <RoleChip member={m} />
                  <TwoFactorChip member={m} />
                </p>
                <p className="mt-[2px] text-[11px] text-muted">
                  {t('settings.members.details', {
                    created: format.date(m.created_at),
                    active: m.last_active ? format.ago(m.last_active, now) : t('settings.members.never'),
                  })}
                </p>
                <MemberProjects member={m} />
              </div>
              <ResetTwoFactorButton member={m} />
              <AccessButton member={m} />
              {!m.current && (
                <button type="button" className={SECONDARY} onClick={() => setRemoving(m)}>
                  {t('settings.members.remove')}
                </button>
              )}
            </li>
          ))}
        </ul>
      )}
      <p role="note" className="max-w-[64ch] text-[12px] text-attention">
        {t('settings.members.rights')}
      </p>
      <button type="button" className={BUTTON} onClick={() => setAdding(true)}>
        {t('settings.members.add')}
      </button>
      {adding && <AddMemberDialog onClose={() => setAdding(false)} />}
      {removing && <RemoveMemberDialog member={removing} onClose={() => setRemoving(null)} />}
    </Section>
  )
}

function AddMemberDialog({ onClose }: { onClose: () => void }) {
  const { t } = useTranslation()
  const errorText = useErrorText()
  const create = useCreateMember()
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  // A member until said otherwise: the narrower rights.
  const [access, setAccess] = useState<MemberAccess>({ role: 'member', projects: [] })
  const tooShort = password !== '' && password.length < MIN_PASSWORD
  const invalid = !username.trim() || password.length < MIN_PASSWORD

  const submit = (e: FormEvent) => {
    e.preventDefault()
    if (!invalid) create.mutate({ username: username.trim(), password, ...access }, { onSuccess: onClose })
  }

  return (
    <Dialog
      title={t('settings.members.add')}
      onClose={onClose}
      footer={
        <>
          <button type="button" className={SECONDARY} onClick={onClose}>
            {t('common.cancel')}
          </button>
          <button type="submit" form="add-member" disabled={invalid || create.isPending} className={BUTTON}>
            {t('common.add')}
          </button>
        </>
      }
    >
      <form id="add-member" onSubmit={submit} className="flex flex-col gap-3">
        <p className="text-[12px] text-muted">{t('settings.members.addHint')}</p>
        <Field label={t('auth.username')}>
          <input className={FIELD} value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="off" required />
        </Field>
        <Field label={t('settings.members.initialPassword')} note={tooShort && <Note>{t('auth.minLength', { count: MIN_PASSWORD })}</Note>}>
          <input className={FIELD} type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="new-password" required />
        </Field>
        <AccessFields access={access} onChange={setAccess} />
        <Outcome
          error={
            create.error instanceof HttpError && create.error.message === 'unknown_project'
              ? t('settings.members.unknownProject')
              : errorText(create.error, { 409: t('profile.account.taken'), 400: t('profile.account.invalid') })
          }
        />
      </form>
    </Dialog>
  )
}

function RemoveMemberDialog({ member, onClose }: { member: Member; onClose: () => void }) {
  const { t } = useTranslation()
  const errorText = useErrorText()
  const remove = useDeleteMember()
  const [password, setPassword] = useState('')

  const submit = (e: FormEvent) => {
    e.preventDefault()
    if (password) remove.mutate({ id: member.id, password }, { onSuccess: onClose })
  }

  return (
    <Dialog
      title={t('settings.members.removeTitle', { username: member.username })}
      onClose={onClose}
      footer={
        <>
          <button type="button" className={SECONDARY} onClick={onClose}>
            {t('common.cancel')}
          </button>
          <button type="submit" form="remove-member" disabled={!password || remove.isPending} className={DANGER}>
            {t('settings.members.remove')}
          </button>
        </>
      }
    >
      <form id="remove-member" onSubmit={submit} className="flex flex-col gap-3">
        <p className="text-[12px] text-muted">{t('settings.members.removeHint', { username: member.username })}</p>
        <Field label={t('settings.members.yourPassword')}>
          <input className={FIELD} type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" required />
        </Field>
        <Outcome
          error={errorText(remove.error, {
            403: t('profile.errors.wrongPassword'),
            404: t('settings.members.gone'),
            409: t('settings.members.lastAdmin'),
          })}
        />
      </form>
    </Dialog>
  )
}

function DataSection({ settings }: { settings: Settings }) {
  const { t } = useTranslation()
  const errorText = useErrorText()
  const update = useUpdateSettings()
  const { metrics_retention_days: saved, metrics_retention_min_days: min, metrics_retention_max_days: max } = settings
  const [days, setDays] = useState(String(saved))
  const value = Number(days)
  const valid = Number.isInteger(value) && value >= min && value <= max
  const changed = valid && value !== saved

  const submit = (e: FormEvent) => {
    e.preventDefault()
    if (changed) update.mutate({ metrics_retention_days: value })
  }

  return (
    <Section title={t('settings.data.title')} hint={t('settings.data.hint', { count: saved })}>
      <form onSubmit={submit} className="flex flex-col gap-3">
        <Field label={t('settings.data.retention', { min, max })} note={days !== '' && !valid && <Note>{t('settings.data.range', { min, max })}</Note>}>
          <input
            className={`${FIELD} w-32`}
            type="number"
            inputMode="numeric"
            min={min}
            max={max}
            step={1}
            value={days}
            onChange={(e) => {
              setDays(e.target.value)
              update.reset()
            }}
            required
          />
        </Field>
        <Outcome
          error={errorText(update.error, { 400: t('settings.data.range', { min, max }) })}
          success={update.isSuccess && !changed ? t('profile.saved') : null}
        />
        <button type="submit" disabled={!changed || update.isPending} className={BUTTON}>
          {t('common.save')}
        </button>
      </form>
    </Section>
  )
}

function AboutSection() {
  const { t } = useTranslation()
  const errorText = useErrorText()
  const { data: about, error } = useAbout()

  return (
    <Section title={t('settings.about.title')} hint={t('settings.about.hint')}>
      {!about ? (
        <p className="text-muted">{error ? errorText(error) : t('common.loading')}</p>
      ) : (
        <>
          <p>
            <span className="text-[11px] text-muted">{t('settings.about.hub')}</span>
            <span className="ml-2 font-mono">{about.hub_version}</span>
          </p>
          {about.agents.length === 0 ? (
            <p className="text-muted">{t('settings.about.noServers')}</p>
          ) : (
            <ul className="flex flex-col divide-y divide-line rounded-md border border-line">
              {about.agents.map((a) => (
                <li key={a.server_id} className="flex flex-wrap items-center gap-x-4 gap-y-1 px-4 py-3">
                  <span className="min-w-0 flex-1 truncate font-medium">{a.name}</span>
                  {a.outdated && (
                    <span className="rounded-md bg-attention/12 px-2 py-[2px] text-[11px] font-medium text-attention">
                      {t('settings.about.outdated', { version: about.hub_version })}
                    </span>
                  )}
                  <span className="font-mono text-[12px]">{a.version}</span>
                </li>
              ))}
            </ul>
          )}
        </>
      )}
    </Section>
  )
}
