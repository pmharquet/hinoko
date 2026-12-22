import { Link } from '@tanstack/react-router'
import { ChevronRight, GripVertical, Plus, Rocket, Tag, X } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { createPortal } from 'react-dom'
import { Trans, useTranslation } from 'react-i18next'
import { Analyses } from '../ai/Analyses'
import { deploymentAnalysesKey, useDeploymentAnalyses } from '../api/ai'
import { MAX_DEPLOYMENT_LOG, useDeploymentLog, useDeployments, useStartDeployment } from '../api/deployments'
import { useSetCommands } from '../api/projects'
import type { DeploymentSummary, ProjectSummary, ServerSummary } from '../api/types'
import { Dialog } from '../components/Dialog'
import { DocsLink } from '../components/DocsLink'
import { LoadState } from '../components/LoadState'
import { Panel } from '../components/Panel'
import { StatusPill } from '../components/StatusPill'
import { useApiError } from '../lib/apiError'
import { DEPLOYMENT_TONE, deployBlock, suggestedCommands, useOpenDeployment } from '../lib/deploy'
import { useFormat } from '../lib/format'
import { stackOf } from '../lib/projectStatus'
import { BUTTON, CODE, FIELD, SECONDARY } from '../lib/styles'
import { useNow } from '../lib/useNow'

/** What deploying the project runs, a way to run it, and its latest runs. */
export function DeployPanel({
  project,
  server,
  confirmOnMount,
  onConfirmed,
}: {
  project: ProjectSummary
  server: ServerSummary | undefined
  /** Open the confirmation on arrival (when the project can be deployed); `onConfirmed` is called once it was handled. */
  confirmOnMount?: boolean
  onConfirmed?: () => void
}) {
  const { t } = useTranslation()
  const query = useDeployments(project.id)
  const deployments = query.data
  const running = deployments?.find((d) => d.status === 'running')
  const blocked = deployBlock(project, server, !!running)
  const [confirming, setConfirming] = useState(false)
  // Asked from outside (the palette), also while already on this page: shown once the
  // deployments are known, until the confirmation is closed; dropped if it cannot be honoured.
  const asked = !!confirmOnMount && !!deployments && !blocked
  useEffect(() => {
    if (confirmOnMount && deployments && blocked) onConfirmed?.()
  }, [confirmOnMount, deployments, blocked, onConfirmed])
  const close = () => {
    setConfirming(false)
    if (confirmOnMount) onConfirmed?.()
  }

  return (
    <section className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
        <h2 className="text-[14px] font-medium">{t('deploy.title')}</h2>
        <span className="flex-1" />
        <button
          type="button"
          className={`${SECONDARY} flex items-center gap-2`}
          disabled={!!blocked}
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
      <History project={project} query={query} />
      {(confirming || asked) && <DeployDialog project={project} server={server} onClose={close} />}
    </section>
  )
}

function Commands({ project, server }: { project: ProjectSummary; server: ServerSummary | undefined }) {
  const { t } = useTranslation()
  const errorText = useApiError()
  const save = useSetCommands(project.id)
  const stack = stackOf(project)
  const suggestion = project.commands.length === 0 ? suggestedCommands(stack) : []
  // The list being edited, starting from the saved one or the suggestion; ids keep rows (and focus) across moves.
  const [rows, setRows] = useState<Row[]>(() => toRows(project.commands.length ? project.commands : suggestion))
  const draft = rows.map((r) => r.text)
  const cleaned = draft.map((c) => c.trim()).filter(Boolean)
  const changed = cleaned.join('\n') !== project.commands.join('\n')
  const suggested = project.commands.length === 0 && suggestion.length > 0 && cleaned.join('\n') === suggestion.join('\n')

  const update = (next: Row[]) => {
    setRows(next.length ? next : toRows([]))
    save.reset()
  }
  const move = (from: number, to: number) => {
    if (to < 0 || to >= rows.length || to === from) return
    const next = [...rows]
    next.splice(to, 0, ...next.splice(from, 1))
    update(next)
  }

  // Dragging by the handle: the row stays faded in place, a copy follows the pointer anywhere, a line shows where it will land,
  // and it moves there when released.
  const list = useRef<HTMLOListElement>(null)
  const [drag, setDrag] = useState<Drag | null>(null)
  const dragTo = (x: number, y: number) => {
    if (!drag || !list.current) return
    // Its place once dropped: the rows whose middle is above the pointer.
    const to = [...list.current.children].filter((item, i) => {
      const box = item.getBoundingClientRect()
      return i !== drag.from && box.top + box.height / 2 < y
    }).length
    setDrag({ ...drag, x, y, to })
  }
  const drop = () => {
    if (drag) move(drag.from, drag.to)
    setDrag(null)
  }
  // The gap the line is drawn in (before row `gap`), none when the row would stay put.
  const gap = drag && drag.to !== drag.from ? (drag.to < drag.from ? drag.to : drag.to + 1) : null
  // Moving with the keyboard keeps the focus on the moved row's handle.
  const focus = useRef<number | null>(null)
  useEffect(() => {
    if (focus.current === null) return
    list.current?.querySelector<HTMLElement>(`[data-handle="${focus.current}"]`)?.focus()
    focus.current = null
  })

  return (
    <div className="flex flex-col gap-3">
      <p className="text-[11.5px] text-muted">
        <Trans
          i18nKey="deploy.commandsHelp"
          values={{ server: server?.name ?? '', path: project.path }}
          components={{
            b: <span className="text-fg" />,
            code: <code className="font-mono" />,
          }}
        />{' '}
        <DocsLink section="deployment" />
      </p>
      {project.builtin && (
        <p className="text-[11.5px] text-muted">
          {t('deploy.selfUpdateHelp')} <DocsLink section="update" />
        </p>
      )}
      <ol ref={list} className="flex flex-col gap-2">
        {rows.map((row, i) => (
          <li key={row.id} className={`relative flex items-center gap-1 rounded-md transition-opacity ${drag?.from === i ? 'opacity-35' : ''}`}>
            {gap === i && <DropLine edge="top" />}
            {gap === rows.length && i === rows.length - 1 && <DropLine edge="bottom" />}
            <button
              type="button"
              data-handle={i}
              aria-label={t('deploy.reorder', { n: i + 1 })}
              title={t('deploy.reorderHint')}
              disabled={rows.length < 2}
              className={`grid h-7 w-5 shrink-0 touch-none place-items-center rounded text-muted transition-colors hover:text-fg disabled:invisible ${drag?.from === i ? 'cursor-grabbing text-fg' : 'cursor-grab'}`}
              onPointerDown={(e) => {
                if (e.button !== 0) return
                e.preventDefault()
                e.currentTarget.setPointerCapture(e.pointerId)
                const box = e.currentTarget.closest('li')!.getBoundingClientRect()
                setDrag({ from: i, to: i, x: e.clientX, y: e.clientY, dx: e.clientX - box.left, dy: e.clientY - box.top, width: box.width })
              }}
              onPointerMove={(e) => dragTo(e.clientX, e.clientY)}
              onPointerUp={drop}
              onPointerCancel={() => setDrag(null)}
              onKeyDown={(e) => {
                const to = e.key === 'ArrowUp' ? i - 1 : e.key === 'ArrowDown' ? i + 1 : null
                if (to === null || to < 0 || to >= rows.length) return
                e.preventDefault()
                focus.current = to
                move(i, to)
              }}
            >
              <GripVertical aria-hidden="true" className="size-[14px]" />
            </button>
            <span className="w-4 shrink-0 text-right font-mono text-[11px] text-muted">{i + 1}</span>
            <input
              className={`${FIELD} ml-1 min-w-0 flex-1 py-[6px] font-mono text-[12px]`}
              value={row.text}
              placeholder={t('deploy.commandPlaceholder')}
              aria-label={t('deploy.command', { n: i + 1 })}
              spellCheck={false}
              autoComplete="off"
              maxLength={2000}
              onChange={(e) => update(rows.map((r) => (r.id === row.id ? { ...r, text: e.target.value } : r)))}
            />
            <button
              type="button"
              aria-label={t('deploy.removeCommand')}
              title={t('deploy.removeCommand')}
              onClick={() => update(rows.filter((r) => r.id !== row.id))}
              className="grid size-7 shrink-0 place-items-center rounded-md text-muted transition-colors hover:bg-[#23252c] hover:text-fg"
            >
              <X className="size-[13px]" />
            </button>
          </li>
        ))}
      </ol>
      {drag && <DragGhost drag={drag} text={rows[drag.from].text} placeholder={t('deploy.commandPlaceholder')} />}
      <button type="button" className="flex items-center gap-2 self-start text-[12px] text-muted hover:text-fg" onClick={() => update([...rows, ...toRows([''])])}>
        <Plus className="size-[13px]" />
        {t('deploy.addCommand')}
      </button>
      {suggested && <p className="text-[11.5px] text-surveiller">{t('deploy.suggestion', { stack })}</p>}
      {(changed || suggested) && (
        <div className="flex flex-wrap items-center gap-3">
          <button type="button" className={`${BUTTON} py-[6px] text-[12px]`} disabled={save.isPending} onClick={() => save.mutate({ commands: cleaned })}>
            {t('deploy.save')}
          </button>
          {changed && project.commands.length > 0 && (
            <button type="button" className={SECONDARY} onClick={() => update(toRows(project.commands))}>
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

/** A row being dragged: where from, where to, and how far the pointer moved. */
interface Drag {
  from: number
  to: number
  /** The pointer, and where it grabbed the row. */
  x: number
  y: number
  dx: number
  dy: number
  width: number
}

/** The copy of the dragged row under the pointer, above the whole page so it can go anywhere. */
function DragGhost({ drag, text, placeholder }: { drag: Drag; text: string; placeholder: string }) {
  return createPortal(
    <div
      aria-hidden="true"
      style={{ left: drag.x - drag.dx, top: drag.y - drag.dy, width: drag.width }}
      className="pointer-events-none fixed z-50 flex cursor-grabbing items-center gap-1 rounded-md border border-line bg-panel py-[3px] pr-2 shadow-[0_10px_30px_rgba(0,0,0,0.55)]"
    >
      <span className="grid h-7 w-5 shrink-0 place-items-center text-fg">
        <GripVertical className="size-[14px]" />
      </span>
      <span className="w-4 shrink-0 text-right font-mono text-[11px] text-muted">{drag.from + 1}</span>
      <span className={`ml-2 min-w-0 flex-1 truncate font-mono text-[12px] ${text ? 'text-fg' : 'text-muted'}`}>{text || placeholder}</span>
    </div>,
    document.body,
  )
}

/** Where a dragged row will land, in the gap above or below a row. */
function DropLine({ edge }: { edge: 'top' | 'bottom' }) {
  return (
    <span
      aria-hidden="true"
      className={`pointer-events-none absolute inset-x-0 z-20 h-[2px] rounded-full bg-braise ${edge === 'top' ? '-top-[5px]' : '-bottom-[5px]'}`}
    />
  )
}

interface Row {
  id: number
  text: string
}

let lastRow = 0
/** Rows for the editor, at least an empty one to type in. */
function toRows(commands: string[]): Row[] {
  return (commands.length ? commands : ['']).map((text) => ({
    id: ++lastRow,
    text,
  }))
}

function History({ project, query }: { project: ProjectSummary; query: ReturnType<typeof useDeployments> }) {
  const { t } = useTranslation()
  const deployments = query.data
  const [shown, toggle] = useOpenDeployment(deployments)

  return (
    <div className="flex flex-col gap-3">
      <h3 className="text-[12px] text-muted uppercase">{t('deploy.history')}</h3>
      <Panel>
        {!deployments ? (
          <LoadState query={query} className="px-5 py-4" />
        ) : deployments.length === 0 ? (
          <p className="px-5 py-4 text-muted">{project.commands.length ? t('deploy.noDeployment') : t('deploy.noCommandsYet')}</p>
        ) : (
          <ol className="flex flex-col">
            {deployments.map((d) => (
              <DeploymentRow key={d.id} deployment={d} open={shown === d.id} onToggle={() => toggle(d.id)} />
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
      ? t('deploy.error.command_failed', {
          n: d.failed_command + 1,
          code: d.exit_code ?? '—',
        })
      : d.error && t(`deploy.error.${d.error}`)

  return (
    <li className="border-t border-line first:border-t-0">
      <button
        type="button"
        aria-expanded={open}
        onClick={onToggle}
        className="flex w-full min-w-0 items-center gap-3 px-5 py-[11px] text-left transition-colors hover:bg-[#1a1b20]"
      >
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
          {d.started_by ?? '—'} ·{' '}
          <time dateTime={d.started_at} title={format.dateTime(d.started_at)}>
            {format.ago(d.started_at, now)}
          </time>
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
      {open && d.status === 'failed' && <DeploymentAnalyses id={d.id} projectId={d.project_id} />}
    </li>
  )
}

/** The analyses of a failed deployment, and the button that starts one. */
function DeploymentAnalyses({ id, projectId }: { id: string; projectId: string }) {
  const { data } = useDeploymentAnalyses(id)
  return (
    <div className="mx-5 mb-4">
      <Analyses path={`/api/deployments/${id}`} queryKey={deploymentAnalysesKey(id)} analyses={data} projectId={projectId} />
    </div>
  )
}

function LogView({ id, running }: { id: string; running: boolean }) {
  const { t } = useTranslation()
  const format = useFormat()
  const { data, isError } = useDeploymentLog(id, true)
  const log = data?.log
  const ref = useRef<HTMLPreElement>(null)
  // Stays at the bottom while output arrives, unless scrolled up to read.
  const pinned = useRef(true)
  useEffect(() => {
    const pre = ref.current
    if (pre && pinned.current) pre.scrollTop = pre.scrollHeight
  }, [log])

  return (
    <div className="mx-5 mb-4">
      <pre
        ref={ref}
        onScroll={(e) => {
          const pre = e.currentTarget
          pinned.current = pre.scrollHeight - pre.scrollTop - pre.clientHeight < 24
        }}
        className="max-h-[380px] overflow-auto rounded-md border border-line bg-bg px-3 py-2 font-mono text-[11.5px] leading-[1.5] whitespace-pre-wrap text-fg"
      >
        {isError ? t('deploy.logUnavailable') : log === undefined ? t('common.loading') : log || (running ? t('deploy.waiting') : t('deploy.emptyLog'))}
      </pre>
      {data?.truncated && <p className="mt-1.5 text-[11px] text-muted">{t('deploy.truncated', { size: format.bytes(MAX_DEPLOYMENT_LOG) })}</p>}
    </div>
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
            components={{
              b: <span className="font-medium text-fg" />,
              code: <code className="font-mono text-[11.5px]" />,
            }}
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
