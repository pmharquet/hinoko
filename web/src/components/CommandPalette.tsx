import { useNavigate } from '@tanstack/react-router'
import { Box, CornerDownLeft, Database, type LucideIcon, Power, Rocket, Search, Server, SquareTerminal } from 'lucide-react'
import { useEffect, useId, useMemo, useRef, useState } from 'react'
import { demoProjects } from '../api/demo'
import type { ServersState } from '../api/hub'
import { isApple } from '../lib/platform'
import { TONE_HEX } from '../lib/tones'
import { useScrollLock } from '../lib/useScrollLock'
import { ALL_NAV_ITEMS } from './nav'
import { PixelFlame } from './PixelFlame'

interface Command {
  id: string
  group: 'Actions' | 'Aller à'
  label: string
  icon: LucideIcon
  /** Right-hand hint: a shortcut or what the target is. */
  hint?: string
  /** Missing for actions the hub cannot run yet. */
  to?: string
  search?: Record<string, string>
}

const PROJECT_HINT = { online: 'Projet en ligne', idle: 'Projet en veille', deploying: 'Déploiement', failed: 'Projet en panne' }

// Actions need hub support that does not exist yet: listed, but not runnable.
const ACTIONS: Command[] = [
  { id: 'deploy', group: 'Actions', label: 'Déployer orbit-web', icon: Rocket },
  { id: 'restart', group: 'Actions', label: 'Redémarrer api-gateway', icon: Power },
  { id: 'ssh', group: 'Actions', label: 'Ouvrir le terminal SSH', icon: SquareTerminal, hint: isApple ? '⌘ T' : 'Ctrl T' },
  { id: 'backup', group: 'Actions', label: 'Lancer une sauvegarde', icon: Database },
]

const normalize = (s: string) => s.normalize('NFD').replace(/\p{Diacritic}/gu, '').toLowerCase()

/** ⌘K / Ctrl+K palette: jump to a server, project or page. */
export function CommandPalette({ state, onClose }: { state: ServersState | undefined; onClose: () => void }) {
  useScrollLock(true)
  const navigate = useNavigate()
  const listId = useId()
  const [query, setQuery] = useState('')
  const [active, setActive] = useState(0)
  const dialogRef = useRef<HTMLDivElement>(null)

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
    const goTo: Command[] = [
      ...(state?.servers ?? []).map((s) => ({ id: `server-${s.id}`, group: 'Aller à' as const, label: s.name, icon: Server, hint: 'Serveur', to: '/serveurs', search: { serveur: s.id } })),
      ...demoProjects.map((p) => ({ id: `project-${p.name}`, group: 'Aller à' as const, label: p.name, icon: Box, hint: PROJECT_HINT[p.status], to: '/projets' })),
      ...ALL_NAV_ITEMS.map((i) => ({ id: `page-${i.label}`, group: 'Aller à' as const, label: i.label, icon: i.icon, hint: 'Page', to: i.section ? `/${i.section}` : '/' })),
    ]
    const q = normalize(query.trim())
    // Pages only show up once a search is typed, to keep the default list short.
    if (!q) return [...ACTIONS, ...goTo.filter((c) => !c.id.startsWith('page-'))]
    return [...ACTIONS, ...goTo].filter((c) => normalize(`${c.label} ${c.hint ?? ''}`).includes(q))
  }, [state, query])

  const runnable = commands.filter((c) => c.to)
  const current = runnable[Math.min(active, runnable.length - 1)]

  const run = (command: Command | undefined) => {
    if (!command?.to) return
    onClose()
    void navigate({ to: command.to, search: command.search })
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
    } else if (e.key === 'Escape') {
      e.preventDefault()
      onClose()
    }
  }

  const groups = (['Actions', 'Aller à'] as const).map((g) => ({ title: g, items: commands.filter((c) => c.group === g) })).filter((g) => g.items.length)

  return (
    <div className="fixed inset-0 z-50 flex justify-center px-4 pt-[120px] max-sm:pt-16">
      <div aria-hidden="true" className="absolute inset-0 animate-fade bg-[#08060a]/60" onClick={onClose} />
      <div
        ref={dialogRef}
        role="dialog"
        aria-modal="true"
        aria-label="Palette de commandes"
        className="relative flex max-h-[min(560px,calc(100dvh-160px))] w-full max-w-[560px] animate-pop flex-col self-start overflow-hidden rounded-xl border border-[#3a3340] bg-panel shadow-2xl shadow-black/50"
        onKeyDown={onKeyDown}
      >
        <div className="flex items-center gap-[10px] px-4 py-[14px]">
          <Search className="size-4 shrink-0 text-muted" />
          <input
            autoFocus
            role="combobox"
            aria-label="Rechercher une commande"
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
            placeholder="Tape une commande ou cherche un projet…"
            className="min-w-0 flex-1 bg-transparent text-[13px] text-fg outline-none placeholder:text-muted"
          />
          <kbd className="rounded-[5px] border border-[#3a3340] px-[6px] py-[2px] font-sans text-[10.5px] text-muted">Échap</kbd>
        </div>

        <div id={listId} role="listbox" aria-label="Commandes" className="overflow-y-auto overscroll-contain">
          {groups.length === 0 && <p className="border-t border-line px-[18px] py-6 text-center text-muted">Aucun résultat pour « {query} »</p>}
          {groups.map((group) => (
            <div key={group.title} role="group" aria-label={group.title} className="flex flex-col gap-[2px] border-t border-line p-2">
              <p className="px-[10px] pt-[6px] pb-1 text-[11px] font-medium text-muted">{group.title}</p>
              {group.items.map((c) => {
                const selected = c === current
                return (
                  <div
                    key={c.id}
                    id={`${listId}-${c.id}`}
                    role="option"
                    aria-selected={selected}
                    aria-disabled={!c.to}
                    onMouseMove={() => c.to && !selected && setActive(runnable.indexOf(c))}
                    onClick={() => run(c)}
                    className={`flex items-center gap-[10px] rounded-[7px] px-[10px] py-[9px] text-[12.5px] ${selected ? 'bg-[#221d27]' : ''} ${c.to ? 'cursor-pointer' : 'cursor-default text-fg/45'}`}
                  >
                    <c.icon className="size-4 shrink-0" strokeWidth={1.75} />
                    <span className="min-w-0 flex-1 truncate">{c.label}</span>
                    {selected ? (
                      <CornerDownLeft className="size-[13px] text-muted" />
                    ) : (
                      <span className="text-[11px] text-muted">{c.to ? c.hint : 'Bientôt'}</span>
                    )}
                  </div>
                )
              })}
            </div>
          ))}
        </div>

        <div className="flex items-center gap-2 border-t border-line bg-[#110f14] px-4 py-[10px] text-[11px] text-muted">
          <span className="flex-1">↑ ↓ pour naviguer · ⏎ pour lancer</span>
          <PixelFlame color={TONE_HEX.braise} />
          <span className="font-brand text-fg">hinoko</span>
        </div>
      </div>
    </div>
  )
}
