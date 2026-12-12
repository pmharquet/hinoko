import { Link } from '@tanstack/react-router'
import { ArrowDown, ArrowUp, ChevronRight, Plus, Rocket, Tag, X } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { Trans, useTranslation } from 'react-i18next'
import { useDeploymentLog, useDeployments, useStartDeployment } from '../api/deployments'
import { useSetCommands } from '../api/projects'
import type { DeploymentSummary, ProjectSummary, ServerSummary } from '../api/types'
import { Dialog } from '../components/Dialog'
import { Panel } from '../components/Panel'
import { StatusPill } from '../components/StatusPill'
import { useApiError } from '../lib/apiError'
import { DEPLOYMENT_TONE, suggestedCommands } from '../lib/deploy'
import { useFormat } from '../lib/format'
import { BUTTON, CODE, FIELD, SECONDARY } from '../lib/styles'
import { useNow } from '../lib/useNow'

/** What deploying the project runs, a way to run it, and its latest runs. */
export function DeployPanel({ project, server }: { project: ProjectSummary; server: ServerSummary | undefined }) {
  const { t } = useTranslation()
  const usable = project.state === 'ready' && project.found && !!server?.online
  const { data: deployments } = useDeployments(project.id)
  const running = deployments?.find((d) => d.status === 'running')
  const [confirming, setConfirming] = useState(false)

  return (
    <section className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
        <h2 className="text-[14px] font-medium">{t('deploy.title')}</h2>
        <span className="flex-1" />
        <button
          type="button"
          className={`${SECONDARY} flex items-center gap-2`}
          disabled={!usable || project.commands.length === 0 || !!running}
          title={project.commands.length === 0 ? t('deploy.noCommandsYet') : undefined}
          onClick={() => setConfirming(true)}
        >
          <Rocket className="size-[12px]" />
          {running ? t('deploy.running') : t('deploy.deploy')}
        </button>
      </div>
      <Panel className="flex flex-col gap-4 px-5 py-4">
        <Commands project={project} server={server} />
      </Panel>
      <History project={project} deployments={deployments} />
      {confirming && <DeployDialog project={project} server={server} onClose={() => setConfirming(false)} />}
    </section>
  )
}

function Commands({ project, server }: { project: ProjectSummary; server: ServerSummary | undefined }) {
  const { t } = useTranslation()
  const errorText = useApiError()
  const save = useSetCommands(project.id)
  const suggestion = project.commands.length === 0 ? suggestedCommands(project.repo?.stack) : []
  // The list being edited; starts from the saved one, or the suggestion.
  const [draft, setDraft] = useState<string[]>(() => (project.commands.length ? project.commands : suggestion.length ? suggestion : ['']))
  const cleaned = draft.map((c) => c.trim()).filter(Boolean)
  const changed = cleaned.join('\n') !== project.commands.join('\n')
  const suggested = project.commands.length === 0 && suggestion.length > 0 && cleaned.join('\n') === suggestion.join('\n')

  const update = (next: string[]) => {
    setDraft(next.length ? next : [''])
    save.reset()
  }
  const move = (from: number, to: number) => {
    const next = [...draft]
    next.splice(to, 0, ...next.splice(from, 1))
    update(next)
  }

  return (
    <div className="flex flex-col gap-3">
      <p className="text-[11.5px] text-muted">
        <Trans
          i18nKey="deploy.commandsHelp"
          values={{ server: server?.name ?? '', path: project.path }}
          components={{ b: <span className="text-fg" />, code: <code className="font-mono" /> }}
        />
      </p>
      {project.builtin && <p className="text-[11.5px] text-muted">{t('deploy.selfUpdateHelp')}</p>}
      <ol className="flex flex-col gap-2">
        {draft.map((command, i) => (
          <li key={i} className="flex items-center gap-2">
            <span className="w-4 shrink-0 text-right font-mono text-[11px] text-muted">{i + 1}</span>
            <input
              className={`${FIELD} min-w-0 flex-1 py-[6px] font-mono text-[12px]`}
              value={command}
              placeholder={t('deploy.commandPlaceholder')}
              aria-label={t('deploy.command', { n: i + 1 })}
              spellCheck={false}
              autoComplete="off"
              maxLength={2000}
              onChange={(e) => update(draft.map((c, j) => (j === i ? e.target.value : c)))}
            />
            <IconButton label={t('deploy.moveUp')} disabled={i === 0} onClick={() => move(i, i - 1)}>
              <ArrowUp className="size-[13px]" />
            </IconButton>
            <IconButton label={t('deploy.moveDown')} disabled={i === draft.length - 1} onClick={() => move(i, i + 1)}>
              <ArrowDown className="size-[13px]" />
            </IconButton>
            <IconButton label={t('deploy.removeCommand')} onClick={() => update(draft.filter((_, j) => j !== i))}>
              <X className="size-[13px]" />
            </IconButton>
          </li>
        ))}
      </ol>
      <button type="button" className="flex items-center gap-2 self-start text-[12px] text-muted hover:text-fg" onClick={() => update([...draft, ''])}>
        <Plus className="size-[13px]" />
        {t('deploy.addCommand')}
      </button>
      {suggested && <p className="text-[11.5px] text-surveiller">{t('deploy.suggestion', { stack: project.repo?.stack })}</p>}
      {(changed || suggested) && (
        <div className="flex flex-wrap items-center gap-3">
          <button type="button" className={`${BUTTON} py-[6px] text-[12px]`} disabled={save.isPending} onClick={() => save.mutate({ commands: cleaned })}>
            {t('deploy.save')}
          </button>
          {changed && project.commands.length > 0 && (
            <button type="button" className={SECONDARY} onClick={() => update(project.commands)}>
              {t('common.cancel')}
            </button>
          )}
        </div>
      )}
      {save.isError && (
        <p role="alert" className="text-panne">
          {errorText(save.error)}
        </p>
      )}
    </div>
  )
}

function IconButton({ label, disabled, onClick, children }: { label: string; disabled?: boolean; onClick: () => void; children: React.ReactNode }) {
  return (
    <button
      type="button"
      aria-label={label}
      title={label}
      disabled={disabled}
      onClick={onClick}
      className="grid size-7 shrink-0 place-items-center rounded-md text-muted transition-colors hover:bg-[#23252c] hover:text-fg disabled:invisible"
    >
      {children}
    </button>
  )
}

function History({ project, deployments }: { project: ProjectSummary; deployments?: DeploymentSummary[] }) {
  const { t } = useTranslation()
  // `undefined`: follow the running deployment, if any; `null`: none open.
  const [open, setOpen] = useState<string | null>()
  const shown = open === undefined ? deployments?.find((d) => d.status === 'running')?.id : open

  return (
    <div className="flex flex-col gap-3">
      <h3 className="text-[12px] text-muted uppercase">{t('deploy.history')}</h3>
      <Panel>
        {!deployments ? (
          <p className="px-5 py-4 text-muted">{t('common.loading')}</p>
        ) : deployments.length === 0 ? (
          <p className="px-5 py-4 text-muted">{project.commands.length ? t('deploy.noDeployment') : t('deploy.noCommandsYet')}</p>
        ) : (
          <ol className="flex flex-col">
            {deployments.map((d) => (
              <DeploymentRow key={d.id} deployment={d} open={shown === d.id} onToggle={() => setOpen(shown === d.id ? null : d.id)} />
            ))}
          </ol>
        )}
      </Panel>
    </div>
  )
}

/** A deployment, its output shown below when open; `project` names it in lists mixing projects. */
export function DeploymentRow({
  deployment: d,
  project,
  open,
  onToggle,
}: {
  deployment: DeploymentSummary
  project?: ProjectSummary
  open: boolean
  onToggle: () => void
}) {
  const { t } = useTranslation()
  const format = useFormat()
  const now = useNow(d.status === 'running' ? 1_000 : 30_000)
  const end = d.finished_at ? Date.parse(d.finished_at) : now
  const seconds = Math.max(0, Math.round((end - Date.parse(d.started_at)) / 1000))
  const duration = seconds < 60 ? t('deploy.seconds', { s: seconds }) : t('deploy.minutes', { m: Math.floor(seconds / 60), s: seconds % 60 })
  const reason =
    d.error === 'command_failed' && d.failed_command !== null
      ? t('deploy.error.command_failed', { n: d.failed_command + 1, code: d.exit_code ?? '—' })
      : d.error && t(`deploy.error.${d.error}`)

  return (
    <li className="border-t border-line first:border-t-0">
      <button type="button" aria-expanded={open} onClick={onToggle} className="flex w-full min-w-0 items-center gap-3 px-5 py-[11px] text-left transition-colors hover:bg-[#1a1b20]">
        <ChevronRight aria-hidden="true" className={`size-[13px] shrink-0 text-muted transition-transform ${open ? 'rotate-90' : ''}`} />
        <StatusPill tone={DEPLOYMENT_TONE[d.status]} flame>
          {t(`deploy.status.${d.status}`)}
        </StatusPill>
        <span className="flex min-w-0 flex-1 flex-col">
          <span className="flex min-w-0 items-center gap-[5px]">
            {project && <span className="truncate font-medium">{project.name}</span>}
            {project && <span className="text-muted">·</span>}
            {d.target ? (
              <>
                <Tag aria-hidden="true" className="size-[11px] shrink-0 text-muted" />
                <span className="truncate font-mono text-[12px]">{d.target}</span>
              </>
            ) : (
              <span className="truncate">{t('deploy.redeploy')}</span>
            )}
          </span>
          {reason && <span className="truncate text-[11px] text-panne">{reason}</span>}
        </span>
        <span className="hidden shrink-0 text-right text-[11px] text-muted sm:block">
          {d.started_by ?? '—'} · <time dateTime={d.started_at} title={format.dateTime(d.started_at)}>{format.ago(d.started_at, now)}</time>
        </span>
        <span className="w-[72px] shrink-0 text-right font-mono text-[11px] text-muted">{duration}</span>
      </button>
      {open && project && (
        <Link to="/projets/$projectId" params={{ projectId: project.id }} className="mx-5 mb-2 flex items-center gap-1 text-[11.5px] text-muted hover:text-braise">
          {t('deploy.openProject', { name: project.name })}
          <ChevronRight aria-hidden="true" className="size-[12px]" />
        </Link>
      )}
      {open && <LogView id={d.id} running={d.status === 'running'} />}
    </li>
  )
}

function LogView({ id, running }: { id: string; running: boolean }) {
  const { t } = useTranslation()
  const { data: log, isError } = useDeploymentLog(id, true)
  const ref = useRef<HTMLPreElement>(null)
  // Stays at the bottom while output arrives, unless scrolled up to read.
  const pinned = useRef(true)
  useEffect(() => {
    const pre = ref.current
    if (pre && pinned.current) pre.scrollTop = pre.scrollHeight
  }, [log])

  return (
    <pre
      ref={ref}
      onScroll={(e) => {
        const pre = e.currentTarget
        pinned.current = pre.scrollHeight - pre.scrollTop - pre.clientHeight < 24
      }}
      className="mx-5 mb-4 max-h-[380px] overflow-auto rounded-md border border-line bg-bg px-3 py-2 font-mono text-[11.5px] leading-[1.5] whitespace-pre-wrap text-fg"
    >
      {isError ? t('deploy.logUnavailable') : log === undefined ? t('common.loading') : log || (running ? t('deploy.waiting') : t('deploy.emptyLog'))}
    </pre>
  )
}

/** Confirms running the commands as they are, without changing version. */
function DeployDialog({ project, server, onClose }: { project: ProjectSummary; server: ServerSummary | undefined; onClose: () => void }) {
  const { t } = useTranslation()
  const errorText = useApiError()
  const start = useStartDeployment(project.id)
  return (
    <Dialog
      title={t('deploy.confirmTitle', { name: project.name })}
      onClose={onClose}
      className="max-w-[520px]"
      footer={
        <>
          <button type="button" className={SECONDARY} onClick={onClose}>
            {t('common.cancel')}
          </button>
          <button type="button" className={`${BUTTON} py-[6px] text-[12px]`} disabled={start.isPending} onClick={() => start.mutate({}, { onSuccess: onClose })}>
            {t('deploy.deploy')}
          </button>
        </>
      }
    >
      <div className="flex flex-col gap-3">
        <p>
          <Trans
            i18nKey="deploy.confirmBody"
            values={{ server: server?.name ?? '', path: project.path }}
            components={{ b: <span className="font-medium text-fg" />, code: <code className="font-mono text-[11.5px]" /> }}
          />
        </p>
        <code className={CODE}>{project.commands.join('\n')}</code>
        {start.isError && (
          <p role="alert" className="text-panne">
            {errorText(start.error)}
          </p>
        )}
      </div>
    </Dialog>
  )
}
