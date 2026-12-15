import { GitBranch, RefreshCw, Tag } from 'lucide-react'
import { useId, useState } from 'react'
import { Trans, useTranslation } from 'react-i18next'
import { useStartDeployment } from '../api/deployments'
import { useCheckout, useFetchProject, useRefs, useSetTrack } from '../api/projects'
import type { CheckoutTarget, ProjectSummary, ServerSummary } from '../api/types'
import { Dialog } from '../components/Dialog'
import { DocsLink } from '../components/DocsLink'
import { Dropdown } from '../components/Dropdown'
import { Panel } from '../components/Panel'
import { useApiError } from '../lib/apiError'
import { useFormat } from '../lib/format'
import { isStable, matches } from '../lib/refs'
import { FIELD, SECONDARY } from '../lib/styles'
import { useNow } from '../lib/useNow'

type Mode = ProjectSummary['track']['kind']

const DEFAULT_PATTERN = 'v*'
/** Matching tags listed under the pattern. */
const SHOWN_TAGS = 8

/**
 * How the project follows its remote: a branch (with the commits it is behind)
 * or releases (the newest tag matching a pattern), and switching between them.
 */
export function VersionPanel({ project, server }: { project: ProjectSummary; server: ServerSummary | undefined }) {
  const { t } = useTranslation()
  const errorText = useApiError()
  const usable = project.state === 'ready' && project.found && !!server?.online
  const [target, setTarget] = useState<CheckoutTarget | null>(null)
  const refs = useRefs(project, usable)
  const setTrack = useSetTrack(project.id)
  // Saved at once; shown as chosen while saving.
  const mode: Mode = (setTrack.isPending && setTrack.variables?.kind) || project.track.kind

  const choose = (next: Mode) => {
    if (next === mode) return
    setTrack.mutate(next === 'branch' ? { kind: 'branch' } : { kind: 'release', pattern: DEFAULT_PATTERN, stable_only: true })
  }

  return (
    <section className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
        <h2 className="text-[14px] font-medium">{t('version.title')}</h2>
        <span className="flex-1" />
        <FetchStatus project={project} usable={usable} />
      </div>
      <Panel className="flex flex-col gap-4 px-5 py-4">
        <div role="group" aria-label={t('version.mode')} className="grid grid-cols-2 gap-1 self-start rounded-lg border border-line bg-bg p-1 sm:min-w-[320px]">
          {(['branch', 'release'] as const).map((m) => (
            <button
              key={m}
              type="button"
              aria-pressed={mode === m}
              disabled={setTrack.isPending}
              onClick={() => choose(m)}
              className={`flex min-w-0 items-center justify-center gap-2 rounded-md px-3 py-[6px] transition-colors ${mode === m ? 'bg-[#221d27] font-medium text-fg' : 'text-muted hover:text-fg'}`}
            >
              {m === 'branch' ? <GitBranch className="size-[13px] shrink-0" strokeWidth={1.75} /> : <Tag className="size-[13px] shrink-0" strokeWidth={1.75} />}
              <span className="truncate">{t(`version.${m}`)}</span>
            </button>
          ))}
        </div>
        <p className="-mt-1 text-[11.5px] text-muted">
          {t(mode === 'branch' ? 'version.branchHelp' : 'version.releaseHelp')} <DocsLink section="versions" />
        </p>

        {!usable && <p className="text-muted">{server?.online ? t('version.unavailable') : t('version.offline')}</p>}
        {usable && refs.isError && (
          <p role="alert" className="text-panne">
            {errorText(refs.error)}
          </p>
        )}
        {usable && refs.data?.remote_error && (
          // git's own words on hover, as for a failed check.
          <p role="status" className="text-[11.5px] text-surveiller" title={refs.data.remote_error.detail}>
            {t('version.localRefs')}
          </p>
        )}
        {usable && mode === 'branch' && <BranchMode project={project} branches={refs.data?.branches} onPick={setTarget} />}
        {usable && mode === 'release' && <ReleaseMode project={project} tags={refs.data?.tags} onPick={setTarget} />}
        {setTrack.isError && (
          <p role="alert" className="text-panne">
            {errorText(setTrack.error)}
          </p>
        )}
      </Panel>
      {target && <CheckoutDialog project={project} server={server} target={target} onClose={() => setTarget(null)} />}
    </section>
  )
}

/** When the agent last asked the remote, and a way to ask it now. */
function FetchStatus({ project, usable }: { project: ProjectSummary; usable: boolean }) {
  const { t } = useTranslation()
  const format = useFormat()
  const errorText = useApiError()
  const now = useNow(30_000)
  const fetch = useFetchProject(project.id)
  const repo = project.repo
  const failure = repo?.fetch_error
  const message = fetch.isError ? errorText(fetch.error) : failure && t(`version.fetchError.${failure.reason}`)
  return (
    <div className="flex min-w-0 items-center gap-3 text-[11.5px]">
      {message ? (
        // git's own words on hover, for whoever has to fix it on the server.
        // It wraps: cut short, the line would lose what to do.
        <span role="alert" className="min-w-0 text-panne" title={fetch.isError ? undefined : failure?.detail}>
          {message}
        </span>
      ) : (
        <span className="min-w-0 truncate text-muted">
          {repo?.fetched_at ? t('version.fetchedAgo', { ago: format.ago(repo.fetched_at, now) }) : t('version.neverFetched')}
        </span>
      )}
      <button type="button" className={`${SECONDARY} flex items-center gap-2`} disabled={!usable || fetch.isPending} onClick={() => fetch.mutate()}>
        <RefreshCw className={`size-[12px] ${fetch.isPending ? 'animate-spin' : ''}`} />
        {t('version.check')}
      </button>
    </div>
  )
}

function BranchMode({ project, branches, onPick }: { project: ProjectSummary; branches?: string[]; onPick: (target: CheckoutTarget) => void }) {
  const { t } = useTranslation()
  const current = project.repo?.branch ?? ''
  const behind = project.repo?.behind ?? 0
  const options = (branches ?? (current ? [current] : [])).map((b) => ({ value: b, label: b }))
  // A detached HEAD (left on a release): no branch to show as selected.
  if (current && !options.some((o) => o.value === current)) options.unshift({ value: current, label: current })
  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-wrap items-center gap-3">
        <span className="text-muted">{t('version.branchLabel')}</span>
        <Dropdown
          label={t('version.branchLabel')}
          placeholder={t('version.pickBranch')}
          value={current}
          options={options}
          onChange={(name) => name !== current && onPick({ kind: 'branch', name })}
          icon={<GitBranch className="size-[13px] shrink-0 text-muted" />}
          className={`${FIELD} min-w-[180px] justify-between py-[6px]`}
        />
        {!branches && <span className="text-[11.5px] text-muted">{t('version.loadingRefs')}</span>}
      </div>
      {!current && <p className="text-[11.5px] text-muted">{t('version.detachedHint')}</p>}
      {behind > 0 && (
        <div className="flex flex-wrap items-center gap-3">
          <p className="text-surveiller">{t('version.behindOn', { count: behind, branch: current })}</p>
          <button type="button" className={SECONDARY} onClick={() => onPick({ kind: 'branch', name: current })}>
            {t('version.pull', { count: behind })}
          </button>
        </div>
      )}
    </div>
  )
}

function ReleaseMode({ project, tags, onPick }: { project: ProjectSummary; tags?: string[]; onPick: (target: CheckoutTarget) => void }) {
  const { t } = useTranslation()
  const errorText = useApiError()
  const patternId = useId()
  const patternHintId = useId()
  const stableId = useId()
  const stableHintId = useId()
  const saved = project.track.kind === 'release' ? project.track : { pattern: DEFAULT_PATTERN, stable_only: true }
  const [pattern, setPattern] = useState(saved.pattern)
  const setTrack = useSetTrack(project.id)
  const stableOnly = setTrack.isPending && setTrack.variables?.kind === 'release' ? setTrack.variables.stable_only : saved.stable_only
  const matching = (tags ?? []).filter((tag) => matches(pattern.trim(), tag) && (!stableOnly || isStable(tag)))
  const current = project.repo?.tag

  // Each change is saved as made: the pattern once typed, the box once ticked.
  const save = (next: { pattern?: string; stable_only?: boolean }) => {
    const track = { kind: 'release' as const, pattern: (next.pattern ?? pattern).trim(), stable_only: next.stable_only ?? stableOnly }
    if (!track.pattern) return setPattern(saved.pattern)
    if (track.pattern !== saved.pattern || track.stable_only !== saved.stable_only) setTrack.mutate(track)
  }

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-start gap-x-8 gap-y-3">
        <div className="flex max-w-[260px] flex-col gap-[6px]">
          <label htmlFor={patternId} className="text-[12px] text-muted">
            {t('version.pattern')}
          </label>
          <input
            id={patternId}
            className={`${FIELD} w-[180px] py-[6px] font-mono text-[12px]`}
            value={pattern}
            maxLength={100}
            spellCheck={false}
            autoComplete="off"
            aria-describedby={patternHintId}
            onChange={(e) => {
              setPattern(e.target.value)
              setTrack.reset()
            }}
            onBlur={() => save({})}
            onKeyDown={(e) => e.key === 'Enter' && save({})}
          />
          <p id={patternHintId} className="text-[11.5px] text-muted">
            {t('version.patternHint')}
          </p>
        </div>
        <div className="flex max-w-[340px] flex-col gap-[6px] sm:pt-[25px]">
          <label htmlFor={stableId} className="flex items-center gap-2">
            <input
              id={stableId}
              type="checkbox"
              className="accent-braise"
              checked={stableOnly}
              disabled={setTrack.isPending}
              aria-describedby={stableHintId}
              onChange={(e) => save({ stable_only: e.target.checked })}
            />
            {t('version.stableOnly')}
          </label>
          <p id={stableHintId} className="text-[11.5px] text-muted">
            {t('version.stableHint')}
          </p>
        </div>
      </div>
      {setTrack.isError && (
        <p role="alert" className="text-panne">
          {errorText(setTrack.error)}
        </p>
      )}

      {!tags ? (
        <p className="text-[11.5px] text-muted">{t('version.loadingRefs')}</p>
      ) : matching.length === 0 ? (
        <p className="text-muted">{t('version.noMatch')}</p>
      ) : (
        <ul className="flex flex-col rounded-md border border-line">
          {matching.slice(0, SHOWN_TAGS).map((tag, i) => (
            <li key={tag} className="flex min-h-[38px] items-center gap-3 border-t border-line px-3 py-[6px] first:border-t-0">
              <Tag aria-hidden="true" className="size-[12px] shrink-0 text-muted" />
              <span className="min-w-0 flex-1 truncate font-mono text-[12px]">{tag}</span>
              {i === 0 && <span className="text-[11px] text-surveiller">{t('version.newest')}</span>}
              {tag === current ? (
                <span className="text-[11px] text-ok">{t('version.current')}</span>
              ) : (
                <button type="button" className={SECONDARY} onClick={() => onPick({ kind: 'tag', name: tag })}>
                  {t('version.install')}
                </button>
              )}
            </li>
          ))}
          {matching.length > SHOWN_TAGS && (
            <li className="border-t border-line px-3 py-[6px] text-[11px] text-muted">{t('version.more', { count: matching.length - SHOWN_TAGS })}</li>
          )}
        </ul>
      )}
    </div>
  )
}

/** The warning before the project's files change on the server. */
function CheckoutDialog({
  project,
  server,
  target,
  onClose,
}: {
  project: ProjectSummary
  server: ServerSummary | undefined
  target: CheckoutTarget
  onClose: () => void
}) {
  const { t } = useTranslation()
  const errorText = useApiError()
  const checkout = useCheckout(project.id)
  const deploy = useStartDeployment(project.id)
  const deployId = useId()
  // With commands, the switch is followed by a deployment unless unticked.
  const [andDeploy, setAndDeploy] = useState(project.commands.length > 0)
  const pending = checkout.isPending || deploy.isPending
  const failure = checkout.error ?? deploy.error
  const confirm = () => (andDeploy ? deploy.mutate({ target }, { onSuccess: onClose }) : checkout.mutate(target, { onSuccess: onClose }))
  const same = target.kind === 'branch' && target.name === project.repo?.branch
  return (
    <Dialog
      title={same ? t('version.pullTitle', { branch: target.name }) : t('version.switchTitle', { name: target.name })}
      onClose={onClose}
      className="max-w-[480px]"
      footer={
        <>
          <button type="button" className={SECONDARY} onClick={onClose}>
            {t('common.cancel')}
          </button>
          <button
            type="button"
            className="rounded-md bg-surveiller px-3 py-[6px] text-[12px] font-medium text-bg disabled:cursor-default disabled:opacity-50"
            disabled={pending}
            onClick={confirm}
          >
            {pending ? t('version.switching') : same ? t('version.pullConfirm') : t('version.switchConfirm', { name: target.name })}
          </button>
        </>
      }
    >
      <div className="flex flex-col gap-2">
        <p>
          <Trans
            i18nKey="version.warning"
            values={{ path: project.path, server: server?.name ?? '', name: target.name }}
            components={{ b: <span className="font-medium text-fg" />, code: <code className="font-mono text-[11.5px]" /> }}
          />
        </p>
        <p className="text-muted">{t('version.warningSafe')}</p>
        {project.commands.length > 0 ? (
          <label htmlFor={deployId} className="mt-1 flex items-start gap-2">
            <input id={deployId} type="checkbox" className="mt-[3px] accent-braise" checked={andDeploy} onChange={(e) => setAndDeploy(e.target.checked)} />
            <span>{t('version.andDeploy')}</span>
          </label>
        ) : (
          <p className="text-muted">{t('version.noDeploy')}</p>
        )}
        {failure && (
          <p role="alert" className="mt-1 text-panne">
            {errorText(failure)}
          </p>
        )}
      </div>
    </Dialog>
  )
}
