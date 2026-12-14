import { Link } from '@tanstack/react-router'
import { Check, Copy, Plus } from 'lucide-react'
import { type FormEvent, useEffect, useId, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useDomains } from '../api/domains'
import { useCreateOidcApp, useDeleteOidcApp, useOidcApps, useRotateOidcSecret, useUpdateOidcApp } from '../api/oidc'
import { useProjects } from '../api/projects'
import type { OidcApp, OidcAppSecret, ProjectSummary } from '../api/types'
import { CodeBlock } from '../components/CodeBlock'
import { Dialog } from '../components/Dialog'
import { DocsLink } from '../components/DocsLink'
import { Dropdown } from '../components/Dropdown'
import { Field } from '../components/FormParts'
import { Empty, ListSection } from '../components/ListSection'
import { Panel } from '../components/Panel'
import { StatusPill } from '../components/StatusPill'
import { useApiError } from '../lib/apiError'
import { useFormat } from '../lib/format'
import { CHIP, CONFIRM, DANGER, FIELD, ICON_BUTTON, SECONDARY } from '../lib/styles'
import { useNow } from '../lib/useNow'

/** The secret (or client id) shown once, and what the dialog showing it is titled. */
interface Shown {
  secret: OidcAppSecret
  title: string
}

/** What is being done: adding an app, or acting on one. */
type Action = { kind: 'add' } | { kind: 'edit' | 'rotate' | 'remove'; app: OidcApp }

/** Sign-in page: every app that signs in with hinoko accounts (OpenID Connect), with the issuer they use. */
export function AppsPanel() {
  const { t } = useTranslation()
  const errorText = useApiError()
  const { data, error } = useOidcApps()
  const [action, setAction] = useState<Action | null>(null)

  return (
    <ListSection
      title={t('apps.title')}
      hint={
        <>
          {t('apps.hint')} <DocsLink section="oidc" />
        </>
      }
      action={<AddButton onClick={() => setAction({ kind: 'add' })} />}
    >
      {!data ? (
        <Empty>{error ? errorText(error) : t('common.loading')}</Empty>
      ) : (
        <>
          <div className="border-b border-line px-5 py-4">
            {data.issuer ? (
              <dl className="flex flex-col gap-2">
                <CopyRow label={t('apps.issuer')} value={data.issuer} />
                <CopyRow label={t('apps.discovery')} value={`${data.issuer}/.well-known/openid-configuration`} />
              </dl>
            ) : (
              <p role="note" className="max-w-[64ch] text-[12px] text-attention">
                {t('apps.off')} <DocsLink section="oidcSetup" />
              </p>
            )}
          </div>
          {data.apps.length === 0 ? (
            <Empty>{t('apps.empty')}</Empty>
          ) : (
            <ul className="flex flex-col divide-y divide-line">
              {data.apps.map((app) => (
                <AppRow key={app.id} app={app} showProject onAction={setAction} />
              ))}
            </ul>
          )}
        </>
      )}
      <AppDialogs action={action} issuer={data?.issuer ?? null} onClose={() => setAction(null)} />
    </ListSection>
  )
}

/** Project page: the project's apps that sign in with hinoko accounts; adding one preselects the project. */
export function ProjectAppsPanel({ project }: { project: ProjectSummary }) {
  const { t } = useTranslation()
  const errorText = useApiError()
  const { data, error } = useOidcApps()
  const [action, setAction] = useState<Action | null>(null)
  const apps = data?.apps.filter((app) => app.project_id === project.id) ?? []

  return (
    <section className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
        <h2 className="text-[14px] font-medium">{t('apps.projectTitle')}</h2>
        <span className="flex-1" />
        <AddButton onClick={() => setAction({ kind: 'add' })} />
      </div>
      <Panel>
        {!data ? (
          <p className={`px-5 py-4 ${error ? 'text-panne' : 'text-muted'}`} role={error ? 'alert' : undefined}>
            {error ? errorText(error) : t('common.loading')}
          </p>
        ) : (
          <>
            <p className="px-5 py-4 text-muted">
              {t('apps.projectHint')} <DocsLink section="oidc" />
            </p>
            {!data.issuer && (
              <p role="note" className="border-t border-line px-5 py-3 text-attention">
                {t('apps.off')} <DocsLink section="oidcSetup" />
              </p>
            )}
            {apps.length === 0 ? (
              <p className="border-t border-line px-5 py-3 text-muted">{t('apps.empty')}</p>
            ) : (
              <ul className="flex flex-col divide-y divide-line border-t border-line">
                {apps.map((app) => (
                  <AppRow key={app.id} app={app} onAction={setAction} />
                ))}
              </ul>
            )}
          </>
        )}
      </Panel>
      <AppDialogs action={action} issuer={data?.issuer ?? null} project={project.id} onClose={() => setAction(null)} />
    </section>
  )
}

function AddButton({ onClick }: { onClick: () => void }) {
  const { t } = useTranslation()
  return (
    <button type="button" className={`${SECONDARY} flex items-center gap-2`} onClick={onClick}>
      <Plus className="size-[12px]" aria-hidden="true" />
      {t('apps.add')}
    </button>
  )
}

/** The dialog of `action`, then the secret it gave, shown once. `project`: preselected when adding an app. */
function AppDialogs({ action, issuer, project, onClose }: { action: Action | null; issuer: string | null; project?: string; onClose: () => void }) {
  const { t } = useTranslation()
  const [shown, setShown] = useState<Shown | null>(null)
  const show = (secret: OidcAppSecret, title: string) => {
    onClose()
    setShown({ secret, title })
  }

  return (
    <>
      {(action?.kind === 'add' || action?.kind === 'edit') && (
        <AppDialog
          app={action.kind === 'edit' ? action.app : null}
          project={project}
          onClose={onClose}
          onCreated={(secret) => show(secret, t('apps.createdTitle', { name: secret.app.name }))}
        />
      )}
      {action?.kind === 'rotate' && (
        <RotateSecretDialog app={action.app} onClose={onClose} onRotated={(secret) => show(secret, t('apps.rotatedTitle', { name: secret.app.name }))} />
      )}
      {action?.kind === 'remove' && <RemoveAppDialog app={action.app} onClose={onClose} />}
      {shown && <SecretDialog shown={shown} issuer={issuer} onClose={() => setShown(null)} />}
    </>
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

/** One app and what can be done to it. `showProject`: name the project it belongs to, with a link to it. */
function AppRow({ app, showProject, onAction }: { app: OidcApp; showProject?: boolean; onAction: (action: Action) => void }) {
  const { t } = useTranslation()
  const format = useFormat()
  const now = useNow(30_000)
  const errorText = useApiError()
  const update = useUpdateOidcApp()
  const { data: projects } = useProjects()
  const project = showProject && app.project_id ? projects?.find((p) => p.id === app.project_id) : undefined
  const used = app.last_used_at ? t('apps.lastUsed', { when: format.ago(app.last_used_at, now) }) : t('apps.neverUsed')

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
    <li className="flex flex-col gap-3 px-5 py-3">
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
        <div className="min-w-0 flex-1">
          <p className="flex flex-wrap items-center gap-2 font-medium">
            <span className="truncate">{app.name}</span>
            {app.public && <span className="rounded-md bg-veille/12 px-2 py-[2px] text-[11px] font-medium text-veille">{t('apps.publicBadge')}</span>}
          </p>
          <p className="mt-[2px] text-[11px] text-muted">
            {project && (
              <>
                <Link to="/projets/$projectId" params={{ projectId: project.id }} className="hover:text-braise">
                  {project.name}
                </Link>
                {' · '}
              </>
            )}
            {showProject && !app.project_id && `${t('apps.adminsOnly')} · `}
            {used}
          </p>
        </div>
        <StatusPill tone={app.enabled ? 'ok' : 'veille'} flame>
          {app.enabled ? t('apps.enabled') : t('apps.disabled')}
        </StatusPill>
      </div>
      <dl className="grid min-w-0 gap-x-3 gap-y-1 text-[11.5px] sm:grid-cols-[auto_minmax(0,1fr)]">
        <dt className="text-muted">{t('apps.clientId')}</dt>
        <dd className="flex min-w-0 items-center gap-2">
          <code className="min-w-0 truncate font-mono">{app.id}</code>
          <CopyButton label={t('apps.clientId')} value={app.id} />
        </dd>
        <dt className="text-muted">{t('apps.redirectUris')}</dt>
        <dd className="min-w-0 font-mono">
          {app.redirect_uris.map((uri) => (
            <span key={uri} className="block truncate" title={uri}>
              {uri}
            </span>
          ))}
        </dd>
      </dl>
      <div className="flex flex-wrap gap-2">
        <button type="button" className={SECONDARY} onClick={() => onAction({ kind: 'edit', app })}>
          {t('apps.edit')}
        </button>
        {!app.public && (
          <button type="button" className={SECONDARY} onClick={() => onAction({ kind: 'rotate', app })}>
            {t('apps.rotate')}
          </button>
        )}
        <button type="button" className={SECONDARY} disabled={update.isPending} onClick={toggle}>
          {app.enabled ? t('apps.disable') : t('apps.enable')}
        </button>
        <button type="button" className={SECONDARY} onClick={() => onAction({ kind: 'remove', app })}>
          {t('apps.remove')}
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

/** Adds an app (`app` null), in `project` unless another one is picked, or edits one. */
function AppDialog({
  app,
  project: initialProject,
  onClose,
  onCreated,
}: {
  app: OidcApp | null
  project?: string
  onClose: () => void
  onCreated: (secret: OidcAppSecret) => void
}) {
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
  const [project, setProject] = useState(app ? (app.project_id ?? '') : (initialProject ?? ''))
  const redirectsField = useRef<HTMLTextAreaElement>(null)
  const id = useId()
  const invalid = !name.trim() || lines(redirects).length === 0

  /** Adds `origin` as a redirect URI of its own and leaves the caret after it, to type the app's path. */
  const suggest = (origin: string) => {
    const before = redirects.trimEnd()
    const next = lines(redirects).includes(origin) ? before : before ? `${before}\n${origin}` : origin
    setRedirects(next)
    requestAnimationFrame(() => {
      redirectsField.current?.focus()
      redirectsField.current?.setSelectionRange(next.length, next.length)
    })
  }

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
      title={app ? t('apps.editTitle', { name: app.name }) : t('apps.addTitle')}
      onClose={onClose}
      className="max-w-[560px]"
      footer={
        <>
          <button type="button" className={SECONDARY} onClick={onClose}>
            {t('common.cancel')}
          </button>
          <button type="submit" form={`${id}-form`} disabled={invalid || mutation.isPending} className={CONFIRM}>
            {app ? t('common.save') : t('apps.create')}
          </button>
        </>
      }
    >
      <form id={`${id}-form`} onSubmit={submit} className="flex flex-col gap-4">
        <Field label={t('apps.name')}>
          <input className={FIELD} value={name} onChange={(e) => setName(e.target.value)} maxLength={64} autoComplete="off" required />
        </Field>
        <Field label={t('apps.project')} note={!project && <span className="text-[11px] text-muted">{t('apps.noProjectHint')}</span>}>
          <Dropdown
            label={t('apps.project')}
            value={project}
            onChange={setProject}
            options={[{ value: '', label: t('apps.noProject') }, ...projects.map((p) => ({ value: p.id, label: p.name }))]}
            panelClassName="max-h-[260px] overflow-y-auto"
          />
        </Field>
        <div className="flex flex-col gap-1">
          <label htmlFor={`${id}-redirects`} className="text-[11px] text-muted">
            {t('apps.redirectUris')}
          </label>
          <textarea
            ref={redirectsField}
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
            {t('apps.redirectHint')} <DocsLink section="oidcApps" />
          </p>
          <RedirectSuggestions project={project} onPick={suggest} />
        </div>
        <div className="flex flex-col gap-1">
          <label htmlFor={`${id}-logouts`} className="text-[11px] text-muted">
            {t('apps.logoutUris')}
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
            {t('apps.logoutHint')}
          </p>
        </div>
        <div className="flex flex-col gap-2">
          <div className="flex flex-col gap-1">
            <label htmlFor={`${id}-backchannel`} className="text-[11px] text-muted">
              {t('apps.backchannelUri')}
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
              {t('apps.backchannelHint')} <DocsLink section="backchannelLogout" />
            </p>
          </div>
          {backchannel.trim() !== '' && (
            <CheckField
              id={`${id}-backchannel-sid`}
              label={t('apps.backchannelSession')}
              hint={t('apps.backchannelSessionHint')}
              checked={backchannelSid}
              onChange={setBackchannelSid}
            />
          )}
        </div>
        {!app && (
          <CheckField
            id={`${id}-public`}
            label={t('apps.public')}
            hint={t('apps.publicHint')}
            checked={isPublic}
            onChange={setPublic}
          />
        )}
        <CheckField id={`${id}-refresh`} label={t('apps.refreshTokens')} hint={t('apps.refreshHint')} checked={refresh} onChange={setRefresh} />
        {mutation.isError && (
          <p role="alert" className="text-[12px] text-panne">
            {errorText(mutation.error)}
          </p>
        )}
      </form>
    </Dialog>
  )
}

/** The addresses of `project`'s domains, each the start of a redirect URI to complete with the app's path. Wildcard domains name no single address. */
function RedirectSuggestions({ project, onPick }: { project: string; onPick: (origin: string) => void }) {
  const { t } = useTranslation()
  const labelId = useId()
  const { data: domains = [] } = useDomains()
  const origins = [
    ...new Set(
      domains
        .filter((d) => d.project_id === project && !d.hostname.includes('*'))
        .sort((a, b) => Number(b.primary) - Number(a.primary))
        .map((d) => `https://${d.hostname}/`),
    ),
  ]
  if (!project || origins.length === 0) return null

  return (
    <div role="group" aria-labelledby={labelId} className="flex flex-wrap items-center gap-2 pt-1">
      <span id={labelId} className="text-[11px] text-muted">
        {t('apps.suggestions')}
      </span>
      {origins.map((origin) => (
        <button key={origin} type="button" className={`${CHIP} max-w-full truncate font-mono`} onClick={() => onPick(origin)}>
          {origin}
        </button>
      ))}
    </div>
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
          {t('apps.done')}
        </button>
      }
    >
      <div className="flex flex-col gap-3">
        <div className="flex flex-col gap-1">
          <p className="text-[11px] text-muted">{t('apps.clientId')}</p>
          <CodeBlock code={app.id} label={t('apps.clientId')} />
        </div>
        {secret ? (
          <div className="flex flex-col gap-1">
            <p className="text-[11px] text-muted">{t('apps.clientSecret')}</p>
            <CodeBlock code={secret} label={t('apps.clientSecret')} />
            <p role="note" className="text-[12px] text-attention">
              {t('apps.secretOnce')}
            </p>
          </div>
        ) : (
          <p className="text-[12px] text-muted">{t('apps.publicCreated')}</p>
        )}
        {issuer && (
          <div className="flex flex-col gap-1">
            <p className="text-[11px] text-muted">{t('apps.issuer')}</p>
            <CodeBlock code={issuer} label={t('apps.issuer')} />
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
      title={t('apps.rotateTitle', { name: app.name })}
      onClose={onClose}
      className="max-w-[460px]"
      footer={
        <>
          <button type="button" className={SECONDARY} onClick={onClose}>
            {t('common.cancel')}
          </button>
          <button type="button" className={DANGER} disabled={rotate.isPending} onClick={() => rotate.mutate(app.id, { onSuccess: onRotated })}>
            {t('apps.rotateConfirm')}
          </button>
        </>
      }
    >
      <p>{t('apps.rotateBody')}</p>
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
      title={t('apps.removeTitle', { name: app.name })}
      onClose={onClose}
      className="max-w-[460px]"
      footer={
        <>
          <button type="button" className={SECONDARY} onClick={onClose}>
            {t('common.cancel')}
          </button>
          <button type="button" className={DANGER} disabled={remove.isPending} onClick={() => remove.mutate(app.id, { onSuccess: onClose })}>
            {t('apps.remove')}
          </button>
        </>
      }
    >
      <p>{t('apps.removeBody', { name: app.name })}</p>
      {remove.isError && (
        <p role="alert" className="mt-3 text-panne">
          {errorText(remove.error)}
        </p>
      )}
    </Dialog>
  )
}
