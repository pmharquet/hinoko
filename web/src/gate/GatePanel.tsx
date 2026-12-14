import { Link } from '@tanstack/react-router'
import { Lock, LockOpen, X } from 'lucide-react'
import { type FormEvent, useId, useState } from 'react'
import { Trans, useTranslation } from 'react-i18next'
import { useDomains } from '../api/domains'
import { useProjectGate, useSetProjectGate } from '../api/gate'
import type { ProjectGate, ProjectSummary } from '../api/types'
import { Dialog } from '../components/Dialog'
import { Panel } from '../components/Panel'
import { StatusPill } from '../components/StatusPill'
import { useApiError } from '../lib/apiError'
import { CODE, CONFIRM, DANGER, FIELD, SECONDARY } from '../lib/styles'

const strong = { b: <span className="font-medium text-fg" /> }
/** The root certificate devices of the tunnel trust, to install. */
const rootLink = { a: <a href="/api/vpn/ca.crt" download className="underline decoration-dotted underline-offset-2 hover:text-braise" /> }
/** The tunnel's zones, on the network page. */
const zonesLink = { a: <Link to="/reseau" className="underline decoration-dotted underline-offset-2 hover:text-braise" /> }

/** The hinoko sign-in in front of the project's domains: on or off, and the paths left open. */
export function GatePanel({ project }: { project: ProjectSummary }) {
  const { t } = useTranslation()
  const errorText = useApiError()
  const { data: gate, error } = useProjectGate(project.id)
  const [confirming, setConfirming] = useState(false)
  // Without the hub's public address, there is nowhere to sign in: it can only be turned off.
  const canToggle = !!gate && (gate.enabled || !!gate.sign_in_url)

  return (
    <section className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
        <h2 className="text-[14px] font-medium">{t('gate.title')}</h2>
        {gate?.enabled && (
          <StatusPill tone={gate.tunnel_closed || gate.agent_outdated ? 'attention' : 'ok'} flame>
            {t('gate.on')}
          </StatusPill>
        )}
        <span className="flex-1" />
        {canToggle && (
          <button type="button" className={`${SECONDARY} flex items-center gap-2`} onClick={() => setConfirming(true)}>
            {gate.enabled ? <LockOpen className="size-[12px]" aria-hidden="true" /> : <Lock className="size-[12px]" aria-hidden="true" />}
            {gate.enabled ? t('gate.disable') : t('gate.enable')}
          </button>
        )}
      </div>
      <Panel>
        {!gate ? (
          <p className={`px-5 py-4 ${error ? 'text-panne' : 'text-muted'}`} role={error ? 'alert' : undefined}>
            {error ? errorText(error) : t('common.loading')}
          </p>
        ) : (
          <Body project={project} gate={gate} />
        )}
      </Panel>
      {confirming && gate && <ConfirmDialog project={project} gate={gate} onClose={() => setConfirming(false)} />}
    </section>
  )
}

function Body({ project, gate }: { project: ProjectSummary; gate: ProjectGate }) {
  const { t } = useTranslation()
  const { data: domains } = useDomains()
  const routed = domains?.some((d) => d.project_id === project.id && d.proxy === 'published')
  const notes: { key: 'gate.tunnelOnly' | 'gate.tunnelClosed' | 'gate.agentOutdated' | 'gate.notRouted'; tone: string }[] = []
  if (gate.enabled) {
    if (gate.tunnel_closed) notes.push({ key: 'gate.tunnelClosed', tone: 'text-attention' })
    else if (gate.tunnel_only) notes.push({ key: 'gate.tunnelOnly', tone: 'text-muted' })
    if (gate.agent_outdated) notes.push({ key: 'gate.agentOutdated', tone: 'text-panne' })
    if (domains && !routed) notes.push({ key: 'gate.notRouted', tone: 'text-muted' })
  }
  return (
    <>
      <p className="px-5 py-4 text-muted">{gate.enabled ? t('gate.onIntro') : t('gate.intro')}</p>
      {!gate.sign_in_url && (
        <div className="flex flex-col gap-2 border-t border-line px-5 py-4 text-attention">
          <p>
            <Trans i18nKey="gate.noPublicUrl" components={strong} />
          </p>
          <code className={CODE}>HINOKO_PUBLIC_URL=https://hinoko.example.com</code>
        </div>
      )}
      {notes.map((n) => (
        <p key={n.key} role={n.tone === 'text-panne' ? 'alert' : undefined} className={`border-t border-line px-5 py-3 ${n.tone}`}>
          <Trans i18nKey={n.key} components={rootLink} />
        </p>
      ))}
      {gate.enabled && gate.outside_zones.length > 0 && (
        <p className="border-t border-line px-5 py-3 text-attention">
          <Trans
            i18nKey="gate.outsideZones"
            count={gate.outside_zones.length}
            values={{ domains: gate.outside_zones.join(', ') }}
            components={zonesLink}
          />
        </p>
      )}
      <OpenPaths project={project} gate={gate} />
    </>
  )
}

/** The paths reached without signing in, each with everything below it. */
function OpenPaths({ project, gate }: { project: ProjectSummary; gate: ProjectGate }) {
  const { t } = useTranslation()
  const errorText = useApiError()
  const fieldId = useId()
  const hintId = useId()
  const [path, setPath] = useState('')
  const set = useSetProjectGate(project.id)
  const save = (openPaths: string[], onSuccess?: () => void) => set.mutate({ enabled: gate.enabled, open_paths: openPaths }, { onSuccess })

  const submit = (e: FormEvent) => {
    e.preventDefault()
    const value = path.trim()
    if (value) save([...gate.open_paths, value], () => setPath(''))
  }

  return (
    <div className="flex flex-col gap-3 border-t border-line px-5 py-4">
      <div>
        <label htmlFor={fieldId} className="text-[12.5px] font-medium">
          {t('gate.openPaths')}
        </label>
        <p id={hintId} className="mt-[2px] text-[11.5px] text-muted">
          {t('gate.openPathsHint')}
        </p>
      </div>
      {gate.open_paths.length === 0 ? (
        <p className="text-[12px] text-muted">{t('gate.openPathsNone')}</p>
      ) : (
        <ul className="flex flex-wrap gap-2">
          {gate.open_paths.map((p) => (
            <li key={p} className="flex items-center gap-1 rounded-md border border-line py-[2px] pr-[2px] pl-2 font-mono text-[11.5px]">
              {p}
              <button
                type="button"
                className="grid size-5 place-items-center rounded text-muted transition-colors hover:text-fg disabled:opacity-50"
                title={t('gate.removePath', { path: p })}
                aria-label={t('gate.removePath', { path: p })}
                disabled={set.isPending}
                onClick={() => save(gate.open_paths.filter((o) => o !== p))}
              >
                <X className="size-[12px]" />
              </button>
            </li>
          ))}
        </ul>
      )}
      <form onSubmit={submit} className="flex flex-wrap items-center gap-2">
        <input
          id={fieldId}
          aria-describedby={hintId}
          className={`${FIELD} min-w-0 flex-1 font-mono text-[12.5px]`}
          placeholder={t('gate.pathPlaceholder')}
          value={path}
          onChange={(e) => setPath(e.target.value)}
          autoComplete="off"
          spellCheck={false}
        />
        <button type="submit" className={SECONDARY} disabled={!path.trim() || set.isPending}>
          {t('gate.addPath')}
        </button>
      </form>
      {set.isError && (
        <p role="alert" className="text-panne">
          {errorText(set.error)}
        </p>
      )}
    </div>
  )
}

/** Turning the gate on or off, once its effects are told. */
function ConfirmDialog({ project, gate, onClose }: { project: ProjectSummary; gate: ProjectGate; onClose: () => void }) {
  const { t } = useTranslation()
  const errorText = useApiError()
  const set = useSetProjectGate(project.id)
  const enabling = !gate.enabled
  return (
    <Dialog
      title={t(enabling ? 'gate.enableTitle' : 'gate.disableTitle', { name: project.name })}
      onClose={onClose}
      className="max-w-[520px]"
      footer={
        <>
          <button type="button" className={SECONDARY} onClick={onClose}>
            {t('common.cancel')}
          </button>
          <button
            type="button"
            className={enabling ? CONFIRM : DANGER}
            disabled={set.isPending}
            onClick={() => set.mutate({ enabled: enabling, open_paths: gate.open_paths }, { onSuccess: onClose })}
          >
            {enabling ? (set.isPending ? t('gate.enabling') : t('gate.enable')) : set.isPending ? t('gate.disabling') : t('gate.disable')}
          </button>
        </>
      }
    >
      <div className="flex flex-col gap-3">
        <p>
          <Trans i18nKey={enabling ? 'gate.enableBody' : 'gate.disableBody'} values={{ name: project.name }} components={strong} />
        </p>
        {enabling && (
          <p>
            <Trans i18nKey="gate.enableUser" components={strong} />
          </p>
        )}
      </div>
      {set.isError && (
        <p role="alert" className="mt-3 text-panne">
          {errorText(set.error)}
        </p>
      )}
    </Dialog>
  )
}
