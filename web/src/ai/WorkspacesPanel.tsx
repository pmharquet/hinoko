import { Link } from '@tanstack/react-router'
import { Ellipsis, FileDiff, KeyRound, Play, Plus, Square, SquareTerminal, Trash2 } from 'lucide-react'
import { type FormEvent, useState } from 'react'
import { Trans, useTranslation } from 'react-i18next'
import { useUsername } from '../api/auth'
import { useServerTerminal } from '../api/terminal'
import type { AiWorkspace, ProjectSummary, ServerSummary } from '../api/types'
import {
  useAiTokens,
  useCreateWorkspace,
  usePresets,
  usePushCredential,
  useRemoveWorkspace,
  useSetPushCredential,
  useWorkspaceAction,
  useWorkspaceDiff,
  useWorkspaceGit,
  useWorkspaceKey,
  useWorkspaces,
  useWorkspaceStatus,
} from '../api/workspaces'
import { Dialog } from '../components/Dialog'
import { DocsLink } from '../components/DocsLink'
import { Dropdown, Menu } from '../components/Dropdown'
import { Field, Note, Outcome } from '../components/FormParts'
import { Panel } from '../components/Panel'
import { StatusPill } from '../components/StatusPill'
import { useFormat } from '../lib/format'
import { CHIP, CODE, CONFIRM, DANGER, FIELD, SECONDARY } from '../lib/styles'
import { CHANGE_MARK, STATE_TONE, diffLine, hasUnpushed, isBaseBranch, isWorkspaceName, keyVars, MAX_NAME, ownerOnly } from '../lib/workspaces'
import { openWorkspaceTerminal } from '../terminal/openTerminal'
import { useAiError } from './useAiError'

const ICON = 'size-[13px]'
const BUTTON = `${SECONDARY} flex items-center gap-2`

type Action = { kind: 'changes' | 'keys' | 'remove'; workspace: AiWorkspace }

/** The "AI agent" panel of a project: its AI workspaces, each a clone where an AI agent works on a branch of its own. */
export default function WorkspacesPanel({ project, server }: { project: ProjectSummary; server: ServerSummary | undefined }) {
  const { t } = useTranslation()
  const aiError = useAiError()
  const { data: workspaces, error } = useWorkspaces(project.id)
  const [creating, setCreating] = useState(false)
  const [pushAccess, setPushAccess] = useState(false)
  const [action, setAction] = useState<Action | null>(null)
  const start = useWorkspaceAction(project.id, 'start')
  const stop = useWorkspaceAction(project.id, 'stop')
  const remote = project.kind === 'git' && !!project.repo?.remote_url
  const online = !!server?.online
  // Known only while the agent is connected.
  const unavailable = online && !server.workspaces
  const offline = online ? undefined : t('errors.server_offline')

  let body
  if (!remote) body = <p className="px-5 py-4 text-muted">{t('aiWorkspaces.noRemote')}</p>
  else if (error) body = <p role="alert" className="px-5 py-4 text-panne">{aiError(error)}</p>
  else if (!workspaces) body = <p className="px-5 py-4 text-muted">{t('common.loading')}</p>
  else if (workspaces.length === 0)
    body = (
      <p className="px-5 py-4 text-muted">
        {t('aiWorkspaces.empty')} <DocsLink section="aiWorkspaces" />
      </p>
    )
  else
    body = (
      <ul className="flex flex-col divide-y divide-line">
        {workspaces.map((w) => (
          <WorkspaceRow
            key={w.id}
            workspace={w}
            server={server}
            offline={offline}
            pending={start.isPending && start.variables === w.id ? 'start' : stop.isPending && stop.variables === w.id ? 'stop' : null}
            onStart={() => start.mutate(w.id)}
            onStop={() => stop.mutate(w.id)}
            onAction={(kind) => setAction({ kind, workspace: w })}
          />
        ))}
      </ul>
    )
  const failed = start.error ?? stop.error

  return (
    <section className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
        <h2 className="text-[14px] font-medium">{t('aiWorkspaces.title')}</h2>
        <span className="flex-1" />
        {remote && (
          <>
            <button type="button" className={BUTTON} onClick={() => setPushAccess(true)}>
              <KeyRound className={ICON} />
              {t('aiWorkspaces.pushAccess')}
            </button>
            <button type="button" className={BUTTON} disabled={!online || unavailable} title={offline} onClick={() => setCreating(true)}>
              <Plus className={ICON} />
              {t('aiWorkspaces.new')}
            </button>
          </>
        )}
      </div>
      {remote && unavailable && <p className="text-[12px] text-attention">{t('aiWorkspaces.unavailable')}</p>}
      <Panel>{body}</Panel>
      {failed && (
        <p role="alert" className="text-[12px] text-panne">
          {aiError(failed)}
        </p>
      )}
      {creating && <CreateDialog project={project} onClose={() => setCreating(false)} />}
      {pushAccess && <PushAccessDialog project={project} onClose={() => setPushAccess(false)} />}
      {action?.kind === 'changes' && <ChangesDialog workspace={action.workspace} onClose={() => setAction(null)} />}
      {action?.kind === 'keys' && <KeysDialog workspace={action.workspace} onClose={() => setAction(null)} />}
      {action?.kind === 'remove' && <RemoveDialog workspace={action.workspace} onClose={() => setAction(null)} />}
    </section>
  )
}

function WorkspaceRow({
  workspace: w,
  server,
  offline,
  pending,
  onStart,
  onStop,
  onAction,
}: {
  workspace: AiWorkspace
  server: ServerSummary | undefined
  offline: string | undefined
  pending: 'start' | 'stop' | null
  onStart: () => void
  onStop: () => void
  onAction: (kind: Action['kind']) => void
}) {
  const { t } = useTranslation()
  const username = useUsername()
  const terminal = useServerTerminal(server?.id ?? '')
  // Started and opened by its owner alone: it uses their subscription.
  const notYours = ownerOnly(w, username) ? t('aiWorkspaces.ownerOnly', { owner: w.owner }) : undefined
  const blocked = offline ?? notYours
  const running = w.state === 'running'
  const open = (session: 'agent' | 'shell') => server && openWorkspaceTerminal(server.id, { id: w.id, name: w.name, session })
  const menu = [
    ...(w.state === 'running' || w.state === 'stopped'
      ? [{ id: 'keys', label: t('aiWorkspaces.keys'), icon: <KeyRound className={ICON} />, onSelect: () => onAction('keys') }]
      : []),
    ...(w.state !== 'creating' ? [{ id: 'remove', label: t('common.remove'), icon: <Trash2 className={ICON} />, onSelect: () => onAction('remove') }] : []),
  ]

  return (
    <li className="flex flex-wrap items-center gap-x-4 gap-y-2 px-5 py-3">
      <div className="min-w-0 flex-1">
        <p className="flex flex-wrap items-center gap-x-3 gap-y-1">
          <span className="truncate font-medium">{w.name}</span>
          <StatusPill tone={STATE_TONE[w.state]} flame>
            {t(`aiWorkspaces.state.${w.state}`)}
          </StatusPill>
        </p>
        <p className="mt-[2px] truncate text-[11.5px] text-muted">
          <code className="font-mono">{w.branch}</code> · {w.preset_name}
          {w.base && ` · ${t('aiWorkspaces.from', { base: w.base })}`}
          {w.use_tokens && w.owner && ` · ${t('aiWorkspaces.subscription', { owner: w.owner })}`}
        </p>
        {w.state === 'failed' && (
          <p className="mt-1 text-[11.5px] text-panne" title={w.error ?? undefined}>
            {t('aiWorkspaces.createFailed')}
          </p>
        )}
      </div>
      {running && terminal && (
        <>
          <button type="button" className={BUTTON} disabled={!!blocked} title={blocked} onClick={() => open('agent')}>
            <SquareTerminal className={ICON} />
            {t('aiWorkspaces.title')}
          </button>
          <button type="button" className={SECONDARY} disabled={!!blocked} title={blocked} onClick={() => open('shell')}>
            {t('aiWorkspaces.shell')}
          </button>
        </>
      )}
      {running && (
        <button type="button" className={BUTTON} disabled={!!offline} title={offline} onClick={() => onAction('changes')}>
          <FileDiff className={ICON} />
          {t('aiWorkspaces.changes')}
        </button>
      )}
      {running && (
        <button type="button" className={BUTTON} disabled={!!offline || !!pending} title={offline} onClick={onStop}>
          <Square className={ICON} />
          {pending === 'stop' ? t('containers.pending.stop') : t('containers.actions.stop')}
        </button>
      )}
      {w.state === 'stopped' && (
        <button type="button" className={BUTTON} disabled={!!blocked || !!pending} title={blocked} onClick={onStart}>
          <Play className={ICON} />
          {pending === 'start' ? t('backups.step.starting') : t('containers.actions.start')}
        </button>
      )}
      {menu.length > 0 && (
        <Menu label={t('common.menu', { name: w.name })} items={menu} className="size-7 text-muted hover:text-fg">
          <Ellipsis className="size-[15px]" />
        </Menu>
      )}
    </li>
  )
}

function CreateDialog({ project, onClose }: { project: ProjectSummary; onClose: () => void }) {
  const { t } = useTranslation()
  const aiError = useAiError()
  const { data: presets, error } = usePresets()
  const { data: tokens } = useAiTokens()
  const create = useCreateWorkspace(project.id)
  const [name, setName] = useState('')
  const [presetId, setPresetId] = useState<string | null>(null)
  const [base, setBase] = useState('')
  const [keys, setKeys] = useState<Record<string, string>>({})
  const [useTokens, setUseTokens] = useState<boolean | null>(null)
  const [docker, setDocker] = useState(false)
  const preset = presets?.find((p) => p.id === presetId) ?? presets?.[0]
  const hasTokens = !!tokens?.some((token) => preset?.token_vars.includes(token.name))
  const withTokens = !!preset?.token_vars.length && (useTokens ?? hasTokens)
  const nameOk = isWorkspaceName(name)
  const valid = nameOk && isBaseBranch(base) && !!preset

  const submit = (e: FormEvent) => {
    e.preventDefault()
    if (!valid || !preset) return
    create.mutate(
      {
        name: name.trim(),
        preset_id: preset.id,
        base: base.trim() || undefined,
        keys: preset.key_vars.filter((v) => keys[v]?.trim()).map((v) => ({ name: v, value: keys[v].trim() })),
        use_tokens: withTokens,
        docker_socket: docker,
      },
      { onSuccess: onClose },
    )
  }

  return (
    <Dialog
      title={t('aiWorkspaces.new')}
      onClose={onClose}
      footer={
        <>
          <button type="button" className={SECONDARY} onClick={onClose}>
            {t('common.cancel')}
          </button>
          <button type="submit" form="new-workspace" className={CONFIRM} disabled={!valid || create.isPending}>
            {t('aiWorkspaces.create')}
          </button>
        </>
      }
    >
      <form id="new-workspace" onSubmit={submit} className="flex flex-col gap-3">
        <Field
          label={t('common.name')}
          note={
            name && !nameOk ? <Note>{t('aiWorkspaces.nameInvalid')}</Note> : <span className="text-[11px] text-muted">{t('aiWorkspaces.nameHint', { name: name.trim() || '…' })}</span>
          }
        >
          <input className={FIELD} value={name} maxLength={MAX_NAME} onChange={(e) => setName(e.target.value)} autoComplete="off" spellCheck={false} required />
        </Field>
        <div className="flex max-w-[360px] flex-col gap-1">
          <span className="text-[11px] text-muted">{t('aiWorkspaces.title')}</span>
          {presets ? (
            <Dropdown
              label={t('aiWorkspaces.title')}
              value={preset?.id ?? ''}
              onChange={setPresetId}
              options={presets.map((p) => ({ value: p.id, label: p.name, hint: <code className="font-mono text-[11px] text-muted">{p.command}</code> }))}
            />
          ) : (
            <p className="text-muted">{error ? aiError(error) : t('common.loading')}</p>
          )}
        </div>
        <Field label={t('aiWorkspaces.base')} note={!isBaseBranch(base) && <Note>{t('errors.invalid_base')}</Note>}>
          <input className={FIELD} value={base} onChange={(e) => setBase(e.target.value)} placeholder={t('aiWorkspaces.basePlaceholder')} autoComplete="off" spellCheck={false} />
        </Field>
        {!!preset?.token_vars.length && (
          <div className="flex flex-col gap-1">
            <label className="flex items-center gap-2">
              <input type="checkbox" className="accent-braise" checked={withTokens} onChange={(e) => setUseTokens(e.target.checked)} />
              {t('aiWorkspaces.useTokens')}
            </label>
            {withTokens && !hasTokens && (
              <p className="text-[11.5px] text-attention">
                <Trans i18nKey="aiWorkspaces.noTokens" components={{ a: <Link to="/profil" className="underline hover:text-braise" /> }} />
              </p>
            )}
          </div>
        )}
        {preset?.key_vars.map((v) => (
          <Field key={v} label={v}>
            <input
              className={`${FIELD} font-mono`}
              type="password"
              value={keys[v] ?? ''}
              onChange={(e) => setKeys({ ...keys, [v]: e.target.value })}
              autoComplete="off"
              spellCheck={false}
            />
          </Field>
        ))}
        {!!preset?.key_vars.length && <p className="text-[11.5px] text-muted">{t('aiWorkspaces.keysHint')}</p>}
        <div className="flex flex-col gap-1">
          <label className="flex items-center gap-2">
            <input type="checkbox" className="accent-braise" checked={docker} onChange={(e) => setDocker(e.target.checked)} />
            {t('aiWorkspaces.dockerSocket')}
          </label>
          {docker && <p className="text-[11.5px] text-attention">{t('aiWorkspaces.dockerSocketHint')}</p>}
        </div>
        <Outcome error={aiError(create.error, { invalid_name: t('aiWorkspaces.nameInvalid'), invalid_url: t('aiWorkspaces.badRemote') })} />
      </form>
    </Dialog>
  )
}

function ChangesDialog({ workspace: w, onClose }: { workspace: AiWorkspace; onClose: () => void }) {
  const { t } = useTranslation()
  const aiError = useAiError()
  const { data: status, error } = useWorkspaceStatus(w.id)
  const { data: diff, error: diffError } = useWorkspaceDiff(w.id)
  const commit = useWorkspaceGit(w.id, 'commit')
  const push = useWorkspaceGit(w.id, 'push')
  const [message, setMessage] = useState('')

  const submit = (e: FormEvent) => {
    e.preventDefault()
    if (message.trim())
      commit.mutate(message.trim(), {
        onSuccess: () => {
          setMessage('')
          push.reset()
        },
      })
  }
  const changed = !!status?.files.length

  return (
    <Dialog title={t('aiWorkspaces.changesTitle', { name: w.name })} onClose={onClose} className="max-w-[960px]">
      {!status ? (
        <p className={error ? 'text-panne' : 'text-muted'}>{error ? aiError(error) : t('common.loading')}</p>
      ) : (
        <div className="flex flex-col gap-4">
          <p className="text-[12px] text-muted">
            <code className="font-mono text-fg">{status.branch ?? w.branch}</code>
            {' · '}
            {status.head ? (
              <span title={status.head.sha}>
                {status.head.summary} <code className="font-mono">{status.head.sha.slice(0, 7)}</code>
              </span>
            ) : (
              t('projects.noCommit')
            )}
            {' · '}
            {status.upstream === null
              ? t('aiWorkspaces.notPushed')
              : status.ahead
                ? t('aiWorkspaces.ahead', { count: status.ahead })
                : t('aiWorkspaces.upToDate', { upstream: status.upstream })}
          </p>
          {changed ? (
            <ul className="flex flex-col gap-[2px] font-mono text-[11.5px]">
              {status.files.map((f) => (
                <li key={f.path} className="flex gap-3">
                  <span className={`w-3 shrink-0 ${CHANGE_MARK[f.change].className}`}>{CHANGE_MARK[f.change].mark}</span>
                  <span className="min-w-0 break-all">{f.from ? `${f.from} → ${f.path}` : f.path}</span>
                </li>
              ))}
            </ul>
          ) : (
            <p className="text-muted">{t('aiWorkspaces.noChanges')}</p>
          )}
          {changed && (diff ? <Patch patch={diff.patch} /> : <p className={diffError ? 'text-panne' : 'text-muted'}>{diffError ? aiError(diffError) : t('common.loading')}</p>)}
          {(status.truncated || diff?.truncated) && <p className="text-[11.5px] text-attention">{t('aiWorkspaces.truncated')}</p>}
          {changed && (
            <form onSubmit={submit} className="flex flex-col gap-2">
              <textarea
                className={`${FIELD} min-h-[72px] font-mono text-[12px]`}
                aria-label={t('aiWorkspaces.message')}
                placeholder={t('aiWorkspaces.message')}
                value={message}
                maxLength={10_000}
                onChange={(e) => {
                  setMessage(e.target.value)
                  commit.reset()
                }}
              />
              <button type="submit" className={`${CONFIRM} self-start`} disabled={!message.trim() || commit.isPending}>
                {t('aiWorkspaces.commit')}
              </button>
            </form>
          )}
          <div className="flex flex-wrap items-center gap-3 border-t border-line pt-3">
            <button type="button" className={SECONDARY} disabled={!hasUnpushed(status) || push.isPending} onClick={() => push.mutate(undefined)}>
              {t('aiWorkspaces.push', { branch: w.branch })}
            </button>
            <Outcome
              error={aiError(commit.error ?? push.error)}
              success={push.isSuccess ? t('aiWorkspaces.pushed', { branch: w.branch }) : commit.isSuccess ? t('aiWorkspaces.committed') : null}
            />
          </div>
        </div>
      )}
    </Dialog>
  )
}

const LINE_CLASS = { file: 'font-semibold text-fg', hunk: 'text-veille', add: 'text-ok', del: 'text-panne', meta: 'text-muted', context: '' }

/** A patch, its lines coloured like git's. */
function Patch({ patch }: { patch: string }) {
  return (
    <pre className={`${CODE} max-h-[45vh]`}>
      {patch.split('\n').map((line, i) => (
        <div key={i} className={LINE_CLASS[diffLine(line)]}>
          {line || ' '}
        </div>
      ))}
    </pre>
  )
}

function KeysDialog({ workspace: w, onClose }: { workspace: AiWorkspace; onClose: () => void }) {
  const { t } = useTranslation()
  const aiError = useAiError()
  const { data: presets } = usePresets()
  const save = useWorkspaceKey(w.project_id, w.id)
  const [values, setValues] = useState<Record<string, string>>({})
  const set = (name: string, value: string | null) =>
    save.mutate({ name, value }, { onSuccess: () => setValues((all) => ({ ...all, [name]: '' })) })

  return (
    <Dialog title={t('aiWorkspaces.keysTitle', { name: w.name })} onClose={onClose}>
      <div className="flex flex-col gap-3">
        <p className="text-[12px] text-muted">{t('aiWorkspaces.keysApply')}</p>
        {keyVars(w, presets).map((v) => (
          <form
            key={v}
            className="flex flex-wrap items-end gap-2"
            onSubmit={(e) => {
              e.preventDefault()
              if (values[v]?.trim()) set(v, values[v].trim())
            }}
          >
            <Field label={v}>
              <input
                className={`${FIELD} font-mono`}
                type="password"
                value={values[v] ?? ''}
                placeholder={w.keys.includes(v) ? '••••••••' : undefined}
                onChange={(e) => setValues({ ...values, [v]: e.target.value })}
                autoComplete="off"
                spellCheck={false}
              />
            </Field>
            <button type="submit" className={SECONDARY} disabled={!values[v]?.trim() || save.isPending}>
              {t('common.save')}
            </button>
            {w.keys.includes(v) && (
              <button type="button" className={SECONDARY} disabled={save.isPending} onClick={() => set(v, null)}>
                {t('common.remove')}
              </button>
            )}
          </form>
        ))}
        <Outcome error={aiError(save.error)} />
      </div>
    </Dialog>
  )
}

function RemoveDialog({ workspace: w, onClose }: { workspace: AiWorkspace; onClose: () => void }) {
  const { t } = useTranslation()
  const aiError = useAiError()
  const remove = useRemoveWorkspace(w.project_id)
  const [deleteFiles, setDeleteFiles] = useState(false)
  const verb = deleteFiles ? 'delete' : 'remove'
  return (
    <Dialog
      title={t(`aiWorkspaces.${verb}Title`, { name: w.name })}
      onClose={onClose}
      className="max-w-[480px]"
      footer={
        <>
          <button type="button" className={SECONDARY} onClick={onClose}>
            {t('common.cancel')}
          </button>
          <button
            type="button"
            className={DANGER}
            disabled={remove.isPending}
            // Not `mutate`'s callbacks: dropping the workspace from the list unmounts this dialog first.
            onClick={() => remove.mutateAsync({ id: w.id, deleteFiles }).then(onClose, () => {})}
          >
            {t(`common.${verb}`)}
          </button>
        </>
      }
    >
      <div className="flex flex-col gap-3">
        <p>
          <Trans i18nKey={`aiWorkspaces.${verb}Body`} values={{ name: w.name }} components={{ b: <span className="font-medium" /> }} />
        </p>
        <label className="flex items-center gap-2">
          <input type="checkbox" className="accent-panne" checked={deleteFiles} onChange={(e) => setDeleteFiles(e.target.checked)} />
          {t('aiWorkspaces.deleteFiles')}
        </label>
        <Outcome error={aiError(remove.error)} />
      </div>
    </Dialog>
  )
}

function PushAccessDialog({ project, onClose }: { project: ProjectSummary; onClose: () => void }) {
  const { t } = useTranslation()
  const format = useFormat()
  const aiError = useAiError()
  const { data: saved, error } = usePushCredential(project.id)
  const set = useSetPushCredential(project.id)
  const [kind, setKind] = useState<'token' | 'ssh_key'>('token')
  const [username, setUsername] = useState('')
  const [secret, setSecret] = useState('')

  const submit = (e: FormEvent) => {
    e.preventDefault()
    if (!secret.trim()) return
    set.mutate(kind === 'token' ? { kind, username: username.trim() || undefined, token: secret.trim() } : { kind, key: secret.trim() }, {
      onSuccess: () => {
        setSecret('')
        setUsername('')
      },
    })
  }

  return (
    <Dialog
      title={t('aiWorkspaces.pushAccess')}
      onClose={onClose}
      footer={
        <>
          {saved && (
            <button type="button" className={SECONDARY} disabled={set.isPending} onClick={() => set.mutate(null)}>
              {t('common.remove')}
            </button>
          )}
          <button type="submit" form="push-access" className={CONFIRM} disabled={!secret.trim() || set.isPending}>
            {t('common.save')}
          </button>
        </>
      }
    >
      <form id="push-access" onSubmit={submit} className="flex flex-col gap-3">
        <p className="text-[12px] text-muted">
          {t('aiWorkspaces.pushHint')} <DocsLink section="aiCredentials" />
        </p>
        <p>
          {saved === undefined
            ? error
              ? aiError(error)
              : t('common.loading')
            : saved
              ? t('aiWorkspaces.pushSaved', { kind: t(`aiWorkspaces.kind.${saved.kind}`), date: format.date(saved.updated_at) })
              : t('aiWorkspaces.pushNone')}
          {saved?.username && <code className="ml-2 font-mono text-[11.5px] text-muted">{saved.username}</code>}
        </p>
        <div className="flex gap-2">
          {(['token', 'ssh_key'] as const).map((k) => (
            <button key={k} type="button" className={CHIP} aria-pressed={kind === k} onClick={() => setKind(k)}>
              {t(`aiWorkspaces.kind.${k}`)}
            </button>
          ))}
        </div>
        {kind === 'token' ? (
          <>
            <Field label={t('auth.username')}>
              <input className={FIELD} value={username} onChange={(e) => setUsername(e.target.value)} placeholder="x-access-token" autoComplete="off" spellCheck={false} />
            </Field>
            <Field label={t('aiWorkspaces.kind.token')}>
              <input className={`${FIELD} font-mono`} type="password" value={secret} onChange={(e) => setSecret(e.target.value)} autoComplete="off" spellCheck={false} />
            </Field>
          </>
        ) : (
          <label className="flex flex-col gap-1">
            <span className="text-[11px] text-muted">{t('aiWorkspaces.privateKey')}</span>
            <textarea
              className={`${FIELD} min-h-[120px] font-mono text-[11.5px]`}
              value={secret}
              onChange={(e) => setSecret(e.target.value)}
              placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"
              autoComplete="off"
              spellCheck={false}
            />
          </label>
        )}
        <Outcome error={aiError(set.error)} success={set.isSuccess && set.variables ? t('profile.saved') : null} />
      </form>
    </Dialog>
  )
}
