import { useRouterState } from '@tanstack/react-router'
import { Bell, Layers } from 'lucide-react'
import { demoUser } from '../api/demo'
import type { ServersState } from '../api/hub'
import { ALL_NAV_ITEMS } from './nav'
import { StatusPill } from './StatusPill'

export function Topbar({ state }: { state: ServersState | undefined }) {
  const path = useRouterState({ select: (s) => s.location.pathname })
  const section = path.replace(/^\//, '')
  const page = ALL_NAV_ITEMS.find((i) => (i.section ?? '') === section)?.label ?? 'Page introuvable'
  const offline = state?.servers.filter((s) => !s.online).length ?? 0

  return (
    <header className="flex h-16 items-center gap-3 border-b border-line px-9">
      <Layers className="size-4 text-muted" strokeWidth={1.75} />
      <span className="text-[11px] text-muted">Workspace</span>
      <span className="px-2 text-muted">/</span>
      <span className="font-medium">{page}</span>
      <div className="flex-1" />
      {offline === 0 ? (
        <StatusPill tone="ok" flame>Tout brûle bien</StatusPill>
      ) : (
        <StatusPill tone="attention">{offline} hors ligne</StatusPill>
      )}
      <button type="button" aria-label="Notifications" className="ml-4 text-muted hover:text-fg">
        <Bell className="size-4" strokeWidth={1.75} />
      </button>
      <span className="ml-3 grid size-6 place-items-center rounded-full bg-line text-[10px]">{demoUser.name[0]}</span>
    </header>
  )
}
