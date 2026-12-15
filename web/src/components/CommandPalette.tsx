import { useNavigate } from '@tanstack/react-router'
import { ChevronRight, CornerDownLeft, FolderGit2, type LucideIcon, Search, Server } from 'lucide-react'
import { useEffect, useId, useMemo, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useBackups } from '../api/backups'
import { useProjectContainerCounts } from '../api/containers'
import { useLatestDeployments } from '../api/deployments'
import { useProjects } from '../api/projects'
import { useTerminalEnabled } from '../api/terminal'
import type { ServerSummary } from '../api/types'
import { ACTIONS, isRunnable, type PaletteAction } from '../lib/paletteActions'
import { TONE_HEX } from '../lib/tones'
import { useScrollLock } from '../lib/useScrollLock'
import { ALL_NAV_ITEMS } from './nav'
import { PixelFlame } from './PixelFlame'

type Group = 'actions' | 'targets' | 'goTo'

interface Command {
  id: string
  group: Group
  label: string
  icon: LucideIcon
  /** Right-hand hint: what the target is. */
  hint?: string
  /** Runs it (closing the palette); missing for what cannot be run, see `soon` and `reason`. */
  run?: () => void
  /** An action that opens a second step: its targets. */
  step?: PaletteAction
  /** Not available yet. */
  soon?: boolean
  /** Why a target cannot be picked. */
  reason?: string
}

const normalize = (s: string) => s.normalize('NFD').replace(/\p{Diacritic}/gu, '').toLowerCase()

/** ⌘K / Ctrl+K palette: jump to a server, a project or a page. */
export function CommandPalette({ servers, onClose }: { servers: ServerSummary[] | undefined; onClose: () => void }) {
  useScrollLock(true)
  const { t } = useTranslation()
  const navigate = useNavigate()
  const listId = useId()
  const [query, setQuery] = useState('')
  const [active, setActive] = useState(0)
  const dialogRef = useRef<HTMLDivElement>(null)
  const terminal = useTerminalEnabled()
  const { data: projects } = useProjects()
  const { data: deployments } = useLatestDeployments()
  const { data: backups } = useBackups()
  // Second step: the action being run and the targets it lists.
  const [action, setAction] = useState<PaletteAction | null>(null)
  const containers = useProjectContainerCounts(projects, servers, action?.needs === 'containers')

  // Give focus back to what opened the palette (search button or page) on close.
  // (read at render: autoFocus moves focus to the input before effects run)
  const [opener] = useState(() => (document.activeElement instanceof HTMLElement ? document.activeElement : null))
  useEffect(
    () => () => {
      if (opener?.isConnected) opener.focus()
    },
    [opener],
  )

  const commands = useMemo<Command[]>(() => {
    const q = normalize(query.trim())
    const match = (c: Command) => normalize(`${c.label} ${c.hint ?? ''}`).includes(q)
    if (action) {
      const context = { servers: servers ?? [], terminal, deployments: deployments ?? [], backups: backups ?? [], containers }
      const targets: Command[] =
        action.target === 'project'
          ? (projects ?? []).map((p) => {
              const why = action.available?.(p, context)
              return { id: `target-${p.id}`, group: 'targets', label: p.name, icon: FolderGit2, hint: t('common.project'), reason: why && t(`palette.reasons.${why}`), run: () => action.run?.(p, navigate) }
            })
          : (servers ?? []).map((s) => {
              const why = action.available?.(s, context)
              return { id: `target-${s.id}`, group: 'targets', label: s.name, icon: Server, hint: t('common.server'), reason: why && t(`palette.reasons.${why}`), run: () => action.run?.(s, navigate) }
            })
      return targets.filter(match)
    }
    const actions: Command[] = ACTIONS.filter((a) => a.id !== 'ssh' || terminal).map((a) => ({
      id: a.id,
      group: 'actions',
      label: t(`palette.actions.${a.id}`),
      icon: a.icon,
      soon: !isRunnable(a),
      step: isRunnable(a) ? a : undefined,
    }))
    const goTo: Command[] = [
      ...(servers ?? []).map((s) => ({ id: `server-${s.id}`, group: 'goTo' as const, label: s.name, icon: Server, hint: t('common.server'), run: () => void navigate({ to: `/serveurs/${s.id}` }) })),
      ...(projects ?? []).map((p) => ({ id: `project-${p.id}`, group: 'goTo' as const, label: p.name, icon: FolderGit2, hint: t('common.project'), run: () => void navigate({ to: `/projets/${p.id}` }) })),
      ...ALL_NAV_ITEMS.map((i) => ({ id: `page-${i.key}`, group: 'goTo' as const, label: t(`nav.${i.key}`), icon: i.icon, hint: t('palette.hints.page'), run: () => void navigate({ to: i.section ? `/${i.section}` : '/' }) })),
    ]
    // Pages and projects only show up once a search is typed, to keep the default list short.
    if (!q) return [...actions, ...goTo.filter((c) => c.id.startsWith('server-'))]
    return [...actions, ...goTo].filter(match)
  }, [servers, terminal, projects, deployments, backups, containers, query, action, navigate, t])

  const runnable = commands.filter((c) => (c.run || c.step) && !c.reason)
  const current = runnable[Math.min(active, runnable.length - 1)]

  const enter = (next: PaletteAction | null) => {
    setAction(next)
    setQuery('')
    setActive(0)
  }
  const run = (command: Command | undefined) => {
    if (!command || command.reason || command.soon) return
    if (command.step) return enter(command.step)
    onClose()
    command.run?.()
  }

  const onKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === 'Tab') {
      // Focus trap: the dialog's focusable elements are the input and nothing else
      // worth tabbing to, so keep focus on whatever is focusable inside it.
      const focusable = dialogRef.current?.querySelectorAll<HTMLElement>('input, button, [href], [tabindex]:not([tabindex="-1"])')
      if (!focusable?.length) return e.preventDefault()
      const first = focusable[0]
      const last = focusable[focusable.length - 1]
      if (e.shiftKey && document.activeElement === first) {
        e.preventDefault()
        last.focus()
      } else if (!e.shiftKey && document.activeElement === last) {
        e.preventDefault()
        first.focus()
      }
    } else if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault()
      if (runnable.length === 0) return
      const step = e.key === 'ArrowDown' ? 1 : -1
      const next = (runnable.indexOf(current) + step + runnable.length) % runnable.length
      setActive(next)
      document.getElementById(`${listId}-${runnable[next]?.id}`)?.scrollIntoView({ block: 'nearest' })
    } else if (e.key === 'Enter') {
      e.preventDefault()
      run(current)
    } else if (e.key === 'Backspace' && action && !query) {
      e.preventDefault()
      enter(null)
    } else if (e.key === 'Escape') {
      e.preventDefault()
      onClose()
    }
  }

  const groups = (['actions', 'targets', 'goTo'] as const).map((g) => ({ id: g, title: g === 'targets' ? (action ? t(`palette.actions.${action.id}`) : '') : g === 'actions' ? t('palette.groups.actions') : t('palette.groups.goTo'), items: commands.filter((c) => c.group === g) })).filter((g) => g.items.length)

  return (
    <div className="fixed inset-0 z-50 flex justify-center px-4 pt-[120px] max-sm:pt-16">
      <div aria-hidden="true" className="absolute inset-0 animate-fade bg-[#08060a]/60" onClick={onClose} />
      <div
        ref={dialogRef}
        role="dialog"
        aria-modal="true"
        aria-label={t('palette.label')}
        className="relative flex max-h-[min(560px,calc(100dvh-160px))] w-full max-w-[560px] animate-pop flex-col self-start overflow-hidden rounded-xl border border-[#3a3340] bg-panel shadow-2xl shadow-black/50"
        onKeyDown={onKeyDown}
      >
        <div className="flex items-center gap-[10px] px-4 py-[14px]">
          <Search className="size-4 shrink-0 text-muted" />
          {action && (
            <span className="flex shrink-0 items-center gap-1 rounded-[5px] bg-[#221d27] px-[7px] py-[2px] text-[11.5px] text-fg">
              {t(`palette.actions.${action.id}`)}
              <ChevronRight aria-hidden="true" className="size-3 text-muted" />
            </span>
          )}
          <input
            autoFocus
            role="combobox"
            aria-label={t('palette.inputLabel')}
            aria-haspopup="listbox"
            aria-autocomplete="list"
            aria-expanded="true"
            aria-controls={listId}
            aria-activedescendant={current ? `${listId}-${current.id}` : undefined}
            value={query}
            onChange={(e) => {
              setQuery(e.target.value)
              setActive(0)
            }}
            placeholder={action ? t(`palette.pick.${action.target}`) : t('palette.placeholder')}
            className="min-w-0 flex-1 bg-transparent text-[13px] text-fg outline-none placeholder:text-muted"
          />
          <kbd className="rounded-[5px] border border-[#3a3340] px-[6px] py-[2px] font-sans text-[10.5px] text-muted">{t('palette.escape')}</kbd>
        </div>

        <div id={listId} role="listbox" aria-label={t('palette.list')} className="overflow-y-auto overscroll-contain">
          {groups.length === 0 && <p className="border-t border-line px-[18px] py-6 text-center text-muted">{t('palette.noResults', { query })}</p>}
          {groups.map((group) => (
            <div key={group.id} role="group" aria-label={group.title} className="flex flex-col gap-[2px] border-t border-line p-2">
              <p className="px-[10px] pt-[6px] pb-1 text-[11px] font-medium text-muted">{group.title}</p>
              {group.items.map((c) => {
                const selected = c === current
                return (
                  <div
                    key={c.id}
                    id={`${listId}-${c.id}`}
                    role="option"
                    aria-selected={selected}
                    aria-disabled={!(c.run || c.step) || !!c.reason}
                    onMouseMove={() => !selected && runnable.includes(c) && setActive(runnable.indexOf(c))}
                    onClick={() => run(c)}
                    className={`flex items-center gap-[10px] rounded-[7px] px-[10px] py-[9px] text-[12.5px] ${selected ? 'bg-[#221d27]' : ''} ${(c.run || c.step) && !c.reason ? 'cursor-pointer' : 'cursor-default text-fg/45'}`}
                  >
                    <c.icon className="size-4 shrink-0" strokeWidth={1.75} />
                    <span className="min-w-0 flex-1 truncate">{c.label}</span>
                    {selected ? (
                      <CornerDownLeft className="size-[13px] text-muted" />
                    ) : (
                      <span className="max-w-[55%] truncate text-[11px] text-muted">{c.reason ?? (c.soon ? t('common.soon') : c.hint)}</span>
                    )}
                  </div>
                )
              })}
            </div>
          ))}
        </div>

        <div className="flex items-center gap-2 border-t border-line bg-[#110f14] px-4 py-[10px] text-[11px] text-muted">
          <span className="flex-1">{t('palette.footer')}</span>
          <PixelFlame color={TONE_HEX.braise} />
          <span className="font-brand text-fg">hinoko</span>
        </div>
      </div>
    </div>
  )
}
