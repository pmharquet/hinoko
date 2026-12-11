import { Link } from '@tanstack/react-router'
import { LogOut, Search } from 'lucide-react'
import { useAuth, useLogout, useUsername } from '../api/auth'
import { demoProjectCount, demoUser } from '../api/demo'
import type { ServersState } from '../api/hub'
import { formatAgo } from '../lib/format'
import { paletteShortcut } from '../lib/platform'
import { useNow } from '../lib/useNow'
import { NAV_SECTIONS, type NavItem, SETTINGS_ITEM } from './nav'
import { PixelFlame } from './PixelFlame'
import { TONE_HEX } from '../lib/tones'

export function Sidebar({ state, open, onSearch }: { state: ServersState | undefined; open: boolean; onSearch: () => void }) {
  const { data: auth } = useAuth()
  const username = useUsername()
  const logout = useLogout()
  const counts = { projects: demoProjectCount, servers: state?.servers.length ?? 0 }

  return (
    <nav
      id="navigation"
      aria-label="Navigation principale"
      className={`fixed inset-y-0 left-0 z-40 flex h-dvh w-[220px] shrink-0 flex-col gap-[26px] overflow-y-auto overscroll-contain border-r border-line bg-panel px-[14px] py-6 transition-transform duration-200 lg:sticky lg:top-0 lg:translate-x-0 ${open ? 'translate-x-0' : '-translate-x-full'}`}
    >
      <div className="flex items-center gap-2 px-2">
        <PixelFlame color={TONE_HEX.braise} scale={2} />
        <span className="font-brand text-[20px] leading-none tracking-normal">hinoko</span>
        <span className="text-[10px] tracking-wide text-muted">BETA</span>
      </div>

      <div className="-mt-2 flex items-center gap-3 rounded-lg border border-line px-[10px] py-[10px]">
        <span className="grid size-[22px] place-items-center rounded-md bg-ok/15 text-[11px] font-semibold text-ok">
          {demoUser.workspace[0]}
        </span>
        <span className="font-medium">{demoUser.workspace}</span>
      </div>

      <button
        type="button"
        onClick={onSearch}
        aria-haspopup="dialog"
        aria-keyshortcuts="Meta+K Control+K"
        className="-my-2 flex items-center gap-2 rounded-md px-[10px] py-2 text-muted transition-colors duration-400 hover:bg-[#23252c] hover:text-fg">
        <Search className="size-[14px]" />
        <span className="flex-1 text-left">Rechercher…</span>
        <kbd className="font-sans text-[11px]">{paletteShortcut}</kbd>
      </button>

      {NAV_SECTIONS.map((section) => (
        <div key={section.title ?? 'main'} className="flex flex-col gap-[6px]">
          {section.title && <p className="mb-1 px-0 text-[11px] font-medium uppercase text-muted">{section.title}</p>}
          {section.items.map((item) => (
            <NavLink key={item.label} item={item} count={item.count && counts[item.count]} />
          ))}
        </div>
      ))}

      <div className="flex-1" />

      <div className="flex flex-col gap-[6px]">
        <NavLink item={SETTINGS_ITEM} />
        <div className="flex items-center gap-3 border-t border-line px-[10px] pt-3">
          <span className="grid size-7 shrink-0 place-items-center rounded-full bg-line text-[10px]">
            {username.slice(0, 2).toUpperCase()}
          </span>
          <div className="min-w-0 flex-1">
            <p className="truncate font-medium">{username}</p>
            <SyncStatus state={state} />
          </div>
          {auth?.kind === 'user' && (
            <button
              type="button"
              aria-label="Se déconnecter"
              title="Se déconnecter"
              disabled={logout.isPending}
              onClick={() => logout.mutate()}
              className="shrink-0 text-muted transition-colors hover:text-fg"
            >
              <LogOut className="size-4" />
            </button>
          )}
        </div>
      </div>
    </nav>
  )
}

function NavLink({ item, count }: { item: NavItem; count?: number }) {
  const Icon = item.icon
  return (
    <Link
      to={item.section ? '/$section' : '/'}
      params={item.section ? { section: item.section } : {}}
      className="flex items-center gap-3 rounded-md px-[10px] py-[9px] text-[11.5px] text-muted transition-colors duration-400 hover:bg-[#23252c] hover:text-fg"
      activeProps={{ className: 'bg-line/60 font-medium !text-fg' }}
      activeOptions={{ exact: true, includeSearch: false }}
    >
      <Icon className="size-[14px]" strokeWidth={1.75} />
      <span className="flex-1">{item.label}</span>
      {count !== undefined && <span className="text-[10.5px] text-muted">{count}</span>}
    </Link>
  )
}

/** One line under the account name: last sync, or how many servers are offline. */
function SyncStatus({ state }: { state: ServersState | undefined }) {
  const now = useNow()
  const servers = state?.servers ?? []
  const offline = servers.filter((s) => !s.online).length
  const lastSync = servers
    .map((s) => s.latest?.ts ?? s.last_seen)
    .sort()
    .at(-1)
  const ok = offline === 0 && lastSync !== undefined
  const text = !lastSync
    ? 'Aucun agent connecté'
    : offline > 0
      ? `${offline} serveur${offline > 1 ? 's' : ''} hors ligne`
      : `Synchro ${formatAgo(state?.demo ? new Date(now - 5_000).toISOString() : lastSync, now)}`

  return (
    <p
      title={ok ? 'Tous les systèmes actifs' : text}
      className={`flex items-center gap-[6px] text-[11px] ${ok ? 'text-muted' : 'text-attention'}`}
    >
      <span className={`size-[6px] shrink-0 rounded-full ${ok ? 'bg-ok' : 'bg-attention'}`} />
      <span className="truncate">{text}</span>
    </p>
  )
}
