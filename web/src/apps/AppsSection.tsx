import { Check, Copy } from 'lucide-react'
import { type FormEvent, useEffect, useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useCreateOidcApp, useDeleteOidcApp, useOidcApps, useRotateOidcSecret, useUpdateOidcApp } from '../api/oidc'
import { useProjects } from '../api/projects'
import type { OidcApp, OidcAppSecret } from '../api/types'
import { CodeBlock } from '../components/CodeBlock'
import { Dialog } from '../components/Dialog'
import { Dropdown } from '../components/Dropdown'
import { Field, Section } from '../components/FormParts'
import { StatusPill } from '../components/StatusPill'
import { useApiError } from '../lib/apiError'
import { useFormat } from '../lib/format'
import { BUTTON, CONFIRM, DANGER, FIELD, ICON_BUTTON, SECONDARY } from '../lib/styles'
import { useNow } from '../lib/useNow'

/** The secret (or client id) shown once, and what the dialog showing it is titled. */
interface Shown {
  secret: OidcAppSecret
  title: string
}

/** Settings → Apps: the apps that sign in with hinoko accounts (OpenID Connect). */
export function AppsSection() {
  const { t } = useTranslation()
  const errorText = useApiError()
  const { data, error } = useOidcApps()
  const [editing, setEditing] = useState<OidcApp | 'new' | null>(null)
  const [rotating, setRotating] = useState<OidcApp | null>(null)
  const [removing, setRemoving] = useState<OidcApp | null>(null)
  const [shown, setShown] = useState<Shown | null>(null)

  return (
    <Section title={t('settings.apps.title')} hint={t('settings.apps.hint')}>
      {!data ? (
        <p className="text-muted">{error ? errorText(error) : t('common.loading')}</p>
      ) : (
        <>
          {data.issuer ? (
            <dl className="flex flex-col gap-2">
              <CopyRow label={t('settings.apps.issuer')} value={data.issuer} />
              <CopyRow label={t('settings.apps.discovery')} value={`${data.issuer}/.well-known/openid-configuration`} />
            </dl>
          ) : (
            <p role="note" className="max-w-[64ch] text-[12px] text-attention">
              {t('settings.apps.off')}
            </p>
          )}
          {data.apps.length === 0 ? (
            <p className="text-muted">{t('settings.apps.empty')}</p>
          ) : (
            <ul className="flex flex-col divide-y divide-line rounded-md border border-line">
              {data.apps.map((app) => (
                <AppRow key={app.id} app={app} onEdit={() => setEditing(app)} onRotate={() => setRotating(app)} onRemove={() => setRemoving(app)} />
              ))}
            </ul>
          )}
        </>
      )}
      <button type="button" className={BUTTON} onClick={() => setEditing('new')}>
        {t('settings.apps.add')}
      </button>
      {editing && (
        <AppDialog
          app={editing === 'new' ? null : editing}
          onClose={() => setEditing(null)}
          onCreated={(secret) => {
            setEditing(null)
            setShown({ secret, title: t('settings.apps.createdTitle', { name: secret.app.name }) })
          }}
        />
      )}
      {rotating && (
        <RotateSecretDialog
          app={rotating}
          onClose={() => setRotating(null)}
          onRotated={(secret) => {
            setRotating(null)
            setShown({ secret, title: t('settings.apps.rotatedTitle', { name: secret.app.name }) })
          }}
        />
      )}
      {removing && <RemoveAppDialog app={removing} onClose={() => setRemoving(null)} />}
      {shown && <SecretDialog shown={shown} issuer={data?.issuer ?? null} onClose={() => setShown(null)} />}
    </Section>
  )
}

/** An icon button copying `value`, named after `label`. */
function CopyButton({ label, value }: { label: string; value: string }) {
  const { t } = useTranslation()
  const [copied, setCopied] = useState(false)

  useEffect(() => {
    if (!copied) return
    const timer = window.setTimeout(() => setCopied(false), 1_500)
    return () => window.clearTimeout(timer)
  }, [copied])

  return (
    <button
      type="button"
      className={ICON_BUTTON}
      aria-label={t('common.copyNamed', { name: label })}
      title={copied ? t('common.copied') : t('common.copy')}
      onClick={() => void navigator.clipboard.writeText(value).then(() => setCopied(true), () => {})}
    >
      {copied ? <Check className="size-[13px] text-ok" /> : <Copy className="size-[13px]" />}
    </button>
  )
}

function CopyRow({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex min-w-0 flex-col gap-1">
      <dt className="text-[11px] text-muted">{label}</dt>
      <dd className="flex min-w-0 items-center gap-2">
        <code className="min-w-0 truncate font-mono text-[12px]">{value}</code>
        <CopyButton label={label} value={value} />
      </dd>
    </div>
  )
}

function AppRow({ app, onEdit, onRotate, onRemove }: { app: OidcApp; onEdit: () => void; onRotate: () => void; onRemove: () => void }) {
  const { t } = useTranslation()
  const format = useFormat()
  const now = useNow(30_000)
  const errorText = useApiError()
  const update = useUpdateOidcApp()
  const { data: projects } = useProjects()
  const project = app.project_id ? projects?.find((p) => p.id === app.project_id) : undefined
  const used = app.last_used_at ? t('settings.apps.lastUsed', { when: format.ago(app.last_used_at, now) }) : t('settings.apps.neverUsed')

  const toggle = () =>
    update.mutate({
      id: app.id,
      name: app.name,
      redirect_uris: app.redirect_uris,
      post_logout_redirect_uris: app.post_logout_redirect_uris,
      refresh_tokens: app.refresh_tokens,
      backchannel_logout_uri: app.backchannel_logout_uri,
      backchannel_logout_session_required: app.backchannel_logout_session_required,
      project_id: app.project_id,
      enabled: !app.enabled,
    })

  return (
    <li className="flex flex-col gap-3 px-4 py-3">
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
        <div className="min-w-0 flex-1">
          <p className="flex flex-wrap items-center gap-2 font-medium">
            <span className="truncate">{app.name}</span>
            {app.public && <span className="rounded-md bg-veille/12 px-2 py-[2px] text-[11px] font-medium text-veille">{t('settings.apps.publicBadge')}</span>}
          </p>
          <p className="mt-[2px] text-[11px] text-muted">{project ? `${project.name} · ${used}` : used}</p>
        </div>
        <StatusPill tone={app.enabled ? 'ok' : 'veille'} flame>
          {app.enabled ? t('settings.apps.enabled') : t('settings.apps.disabled')}
        </StatusPill>
      </div>
      <dl className="grid min-w-0 gap-x-3 gap-y-1 text-[11.5px] sm:grid-cols-[auto_minmax(0,1fr)]">
        <dt className="text-muted">{t('settings.apps.clientId')}</dt>
        <dd className="flex min-w-0 items-center gap-2">
          <code className="min-w-0 truncate font-mono">{app.id}</code>
          <CopyButton label={t('settings.apps.clientId')} value={app.id} />
        </dd>
        <dt className="text-muted">{t('settings.apps.redirectUris')}</dt>
        <dd className="min-w-0 font-mono">
          {app.redirect_uris.map((uri) => (
            <span key={uri} className="block truncate" title={uri}>
              {uri}
            </span>
          ))}
        </dd>
      </dl>
      <div className="flex flex-wrap gap-2">
        <button type="button" className={SECONDARY} onClick={onEdit}>
          {t('settings.apps.edit')}
        </button>
        {!app.public && (
          <button type="button" className={SECONDARY} onClick={onRotate}>
            {t('settings.apps.rotate')}
          </button>
        )}
        <button type="button" className={SECONDARY} disabled={update.isPending} onClick={toggle}>
          {app.enabled ? t('settings.apps.disable') : t('settings.apps.enable')}
        </button>
        <button type="button" className={SECONDARY} onClick={onRemove}>
          {t('settings.apps.remove')}
        </button>
      </div>
      {update.error && (
        <p role="alert" className="text-[12px] text-panne">
          {errorText(update.error)}
        </p>
      )}
    </li>
  )
}

/** The non-empty lines of a text area. */
const lines = (text: string) =>
  text
    .split('\n')
    .map((line) => line.trim())
    .filter(Boolean)

/** Adds an app (`app` null) or edits one. */
function AppDialog({ app, onClose, onCreated }: { app: OidcApp | null; onClose: () => void; onCreated: (secret: OidcAppSecret) => void }) {
  const { t } = useTranslation()
  const errorText = useApiError()
  const create = useCreateOidcApp()
  const update = useUpdateOidcApp()
  const mutation = app ? update : create
  const { data: projects = [] } = useProjects()
  const [name, setName] = useState(app?.name ?? '')
  const [redirects, setRedirects] = useState(app?.redirect_uris.join('\n') ?? '')
  const [logouts, setLogouts] = useState(app?.post_logout_redirect_uris.join('\n') ?? '')
  const [isPublic, setPublic] = useState(app?.public ?? false)
  const [refresh, setRefresh] = useState(app?.refresh_tokens ?? false)
  const [backchannel, setBackchannel] = useState(app?.backchannel_logout_uri ?? '')
  const [backchannelSid, setBackchannelSid] = useState(app?.backchannel_logout_session_required ?? false)
  const [project, setProject] = useState(app?.project_id ?? '')
  const id = useId()
  const invalid = !name.trim() || lines(redirects).length === 0

  const submit = (e: FormEvent) => {
    e.preventDefault()
    if (invalid) return
    const fields = {
      name: name.trim(),
      redirect_uris: lines(redirects),
      post_logout_redirect_uris: lines(logouts),
      refresh_tokens: refresh,
      backchannel_logout_uri: backchannel.trim() || null,
      backchannel_logout_session_required: backchannel.trim() !== '' && backchannelSid,
      project_id: project || null,
    }
    if (app) update.mutate({ id: app.id, ...fields, enabled: app.enabled }, { onSuccess: onClose })
    else create.mutate({ ...fields, public: isPublic }, { onSuccess: onCreated })
  }

  const area = `${FIELD} min-h-[64px] resize-y font-mono text-[12px]`

  return (
    <Dialog
      title={app ? t('settings.apps.editTitle', { name: app.name }) : t('settings.apps.addTitle')}
      onClose={onClose}
      className="max-w-[560px]"
      footer={
        <>
          <button type="button" className={SECONDARY} onClick={onClose}>
            {t('common.cancel')}
          </button>
          <button type="submit" form={`${id}-form`} disabled={invalid || mutation.isPending} className={CONFIRM}>
            {app ? t('common.save') : t('settings.apps.create')}
          </button>
        </>
      }
    >
      <form id={`${id}-form`} onSubmit={submit} className="flex flex-col gap-4">
        <Field label={t('settings.apps.name')}>
          <input className={FIELD} value={name} onChange={(e) => setName(e.target.value)} maxLength={64} autoComplete="off" required />
        </Field>
        <div className="flex flex-col gap-1">
          <label htmlFor={`${id}-redirects`} className="text-[11px] text-muted">
            {t('settings.apps.redirectUris')}
          </label>
          <textarea
            id={`${id}-redirects`}
            className={area}
            rows={2}
            value={redirects}
            placeholder="https://app.example.com/callback"
            autoComplete="off"
            autoCapitalize="none"
            spellCheck={false}
            aria-describedby={`${id}-redirects-hint`}
            onChange={(e) => setRedirects(e.target.value)}
          />
          <p id={`${id}-redirects-hint`} className="text-[11px] text-muted">
            {t('settings.apps.redirectHint')}
          </p>
        </div>
        <div className="flex flex-col gap-1">
          <label htmlFor={`${id}-logouts`} className="text-[11px] text-muted">
            {t('settings.apps.logoutUris')}
          </label>
          <textarea
            id={`${id}-logouts`}
            className={area}
            rows={1}
            value={logouts}
            autoComplete="off"
            autoCapitalize="none"
            spellCheck={false}
            aria-describedby={`${id}-logouts-hint`}
            onChange={(e) => setLogouts(e.target.value)}
          />
          <p id={`${id}-logouts-hint`} className="text-[11px] text-muted">
            {t('settings.apps.logoutHint')}
          </p>
        </div>
        <div className="flex flex-col gap-2">
          <div className="flex flex-col gap-1">
            <label htmlFor={`${id}-backchannel`} className="text-[11px] text-muted">
              {t('settings.apps.backchannelUri')}
            </label>
            <input
              id={`${id}-backchannel`}
              type="url"
              className={`${FIELD} font-mono text-[12px]`}
              value={backchannel}
              placeholder="https://app.example.com/backchannel-logout"
              autoComplete="off"
              autoCapitalize="none"
              spellCheck={false}
              aria-describedby={`${id}-backchannel-hint`}
              onChange={(e) => setBackchannel(e.target.value)}
            />
            <p id={`${id}-backchannel-hint`} className="text-[11px] text-muted">
              {t('settings.apps.backchannelHint')}
            </p>
          </div>
          {backchannel.trim() !== '' && (
            <CheckField
              id={`${id}-backchannel-sid`}
              label={t('settings.apps.backchannelSession')}
              hint={t('settings.apps.backchannelSessionHint')}
              checked={backchannelSid}
              onChange={setBackchannelSid}
            />
          )}
        </div>
        {!app && (
          <CheckField
            id={`${id}-public`}
            label={t('settings.apps.public')}
            hint={t('settings.apps.publicHint')}
            checked={isPublic}
            onChange={setPublic}
          />
        )}
        <CheckField id={`${id}-refresh`} label={t('settings.apps.refreshTokens')} hint={t('settings.apps.refreshHint')} checked={refresh} onChange={setRefresh} />
        <Field label={t('settings.apps.project')}>
          <Dropdown
            label={t('settings.apps.project')}
            value={project}
            onChange={setProject}
            options={[{ value: '', label: t('settings.apps.noProject') }, ...projects.map((p) => ({ value: p.id, label: p.name }))]}
            panelClassName="max-h-[260px] overflow-y-auto"
          />
        </Field>
        {mutation.isError && (
          <p role="alert" className="text-[12px] text-panne">
            {errorText(mutation.error)}
          </p>
        )}
      </form>
    </Dialog>
  )
}

/** A checkbox with its explanation underneath. */
function CheckField({ id, label, hint, checked, onChange }: { id: string; label: string; hint: string; checked: boolean; onChange: (checked: boolean) => void }) {
  return (
    <div className="flex flex-col gap-[2px]">
      <label htmlFor={id} className="flex items-center gap-2">
        <input id={id} type="checkbox" className="accent-braise" checked={checked} aria-describedby={`${id}-hint`} onChange={(e) => onChange(e.target.checked)} />
        {label}
      </label>
      <p id={`${id}-hint`} className="pl-6 text-[11px] text-muted">
        {hint}
      </p>
    </div>
  )
}

/** The client id and the secret, shown this once. */
function SecretDialog({ shown, issuer, onClose }: { shown: Shown; issuer: string | null; onClose: () => void }) {
  const { t } = useTranslation()
  const { app, client_secret: secret } = shown.secret
  return (
    <Dialog
      title={shown.title}
      onClose={onClose}
      className="max-w-[600px]"
      footer={
        <button type="button" className={SECONDARY} onClick={onClose}>
          {t('settings.apps.done')}
        </button>
      }
    >
      <div className="flex flex-col gap-3">
        <div className="flex flex-col gap-1">
          <p className="text-[11px] text-muted">{t('settings.apps.clientId')}</p>
          <CodeBlock code={app.id} label={t('settings.apps.clientId')} />
        </div>
        {secret ? (
          <div className="flex flex-col gap-1">
            <p className="text-[11px] text-muted">{t('settings.apps.clientSecret')}</p>
            <CodeBlock code={secret} label={t('settings.apps.clientSecret')} />
            <p role="note" className="text-[12px] text-attention">
              {t('settings.apps.secretOnce')}
            </p>
          </div>
        ) : (
          <p className="text-[12px] text-muted">{t('settings.apps.publicCreated')}</p>
        )}
        {issuer && (
          <div className="flex flex-col gap-1">
            <p className="text-[11px] text-muted">{t('settings.apps.issuer')}</p>
            <CodeBlock code={issuer} label={t('settings.apps.issuer')} />
          </div>
        )}
      </div>
    </Dialog>
  )
}

function RotateSecretDialog({ app, onClose, onRotated }: { app: OidcApp; onClose: () => void; onRotated: (secret: OidcAppSecret) => void }) {
  const { t } = useTranslation()
  const errorText = useApiError()
  const rotate = useRotateOidcSecret()
  return (
    <Dialog
      title={t('settings.apps.rotateTitle', { name: app.name })}
      onClose={onClose}
      className="max-w-[460px]"
      footer={
        <>
          <button type="button" className={SECONDARY} onClick={onClose}>
            {t('common.cancel')}
          </button>
          <button type="button" className={DANGER} disabled={rotate.isPending} onClick={() => rotate.mutate(app.id, { onSuccess: onRotated })}>
            {t('settings.apps.rotateConfirm')}
          </button>
        </>
      }
    >
      <p>{t('settings.apps.rotateBody')}</p>
      {rotate.isError && (
        <p role="alert" className="mt-3 text-panne">
          {errorText(rotate.error)}
        </p>
      )}
    </Dialog>
  )
}

function RemoveAppDialog({ app, onClose }: { app: OidcApp; onClose: () => void }) {
  const { t } = useTranslation()
  const errorText = useApiError()
  const remove = useDeleteOidcApp()
  return (
    <Dialog
      title={t('settings.apps.removeTitle', { name: app.name })}
      onClose={onClose}
      className="max-w-[460px]"
      footer={
        <>
          <button type="button" className={SECONDARY} onClick={onClose}>
            {t('common.cancel')}
          </button>
          <button type="button" className={DANGER} disabled={remove.isPending} onClick={() => remove.mutate(app.id, { onSuccess: onClose })}>
            {t('settings.apps.remove')}
          </button>
        </>
      }
    >
      <p>{t('settings.apps.removeBody', { name: app.name })}</p>
      {remove.isError && (
        <p role="alert" className="mt-3 text-panne">
          {errorText(remove.error)}
        </p>
      )}
    </Dialog>
  )
}
