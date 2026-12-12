import { useRouterState } from '@tanstack/react-router'
import { Bell, Layers, Menu, X } from 'lucide-react'
import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useUsername } from '../api/auth'
import { useWorkspaceName } from '../api/settings'
import type { ServerSummary } from '../api/types'
import { useFormat } from '../lib/format'
import { useNow } from '../lib/useNow'
import { ALL_NAV_ITEMS } from './nav'
import { StatusPill } from './StatusPill'

export function Topbar({
  servers,
  failed,
  menuOpen,
  onToggleMenu,
}: {
  servers: ServerSummary[] | undefined
  /** The server list could not be fetched. */
  failed: boolean
  menuOpen: boolean
  onToggleMenu: () => void
}) {
  const { t } = useTranslation()
  const path = useRouterState({ select: (s) => s.location.pathname })
  // Detail pages (`/serveurs/<id>`) belong to their section.
  const section = path.split('/')[1] ?? ''
  const item = ALL_NAV_ITEMS.find((i) => (i.section ?? '') === section)
  const page = item ? t(`nav.${item.key}`) : t('shell.notFound')
  const scrolled = useScrolled()
  const username = useUsername()
  const workspace = useWorkspaceName()

  return (
    // Sticky; transparent at the top so the particles show through, solid once the page scrolls.
    <header
      className={`sticky top-0 z-20 flex h-16 items-center gap-3 border-b border-line px-4 transition-colors sm:px-6 lg:px-9 ${scrolled ? 'bg-bg/85 backdrop-blur-md' : 'bg-transparent'}`}
    >
      <button
        type="button"
        aria-label={menuOpen ? t('shell.closeMenu') : t('shell.openMenu')}
        aria-expanded={menuOpen}
        aria-controls="navigation"
        onClick={onToggleMenu}
        className="-ml-1 grid size-8 place-items-center rounded-md text-muted hover:text-fg lg:hidden"
      >
        {menuOpen ? <X className="size-4" /> : <Menu className="size-4" />}
      </button>
      <Layers className="hidden size-4 text-muted sm:block" strokeWidth={1.75} />
      <span className="hidden text-[11px] text-muted sm:inline">{workspace}</span>
      <span className="hidden px-2 text-muted sm:inline">/</span>
      <span className="min-w-0 truncate font-medium">{page}</span>
      <div className="flex-1" />
      <GlobalStatus servers={servers} failed={failed} />
      <button type="button" aria-label={t('shell.notifications')} className="ml-2 text-muted hover:text-fg sm:ml-4">
        <Bell className="size-4" strokeWidth={1.75} />
      </button>
      <span className="ml-3 grid size-6 place-items-center rounded-full bg-line text-[10px]">{username[0]?.toUpperCase()}</span>
    </header>
  )
}

/** The one place that sums up the servers' status, in the same flame style as each server's own. */
function GlobalStatus({ servers, failed }: { servers: ServerSummary[] | undefined; failed: boolean }) {
  const { t } = useTranslation()
  const format = useFormat()
  const now = useNow(10_000)
  if (!servers) return failed ? <StatusPill tone="panne" flame>{t('status.hubUnreachable')}</StatusPill> : null
  if (servers.length === 0) return <StatusPill tone="veille" flame>{t('status.noServers')}</StatusPill>

  const offline = servers.filter((s) => !s.online).length
  const lastSync = servers
    .map((s) => s.latest?.ts ?? s.last_seen)
    .sort()
    .at(-1)
  return (
    <span title={lastSync && t('status.lastSync', { ago: format.ago(lastSync, now) })}>
      {offline === 0 ? (
        <StatusPill tone="ok" flame>{t('status.allGood')}</StatusPill>
      ) : (
        <StatusPill tone="panne" flame>
          {t('status.offline', { count: offline })}
        </StatusPill>
      )}
    </span>
  )
}

function useScrolled() {
  const [scrolled, setScrolled] = useState(() => window.scrollY > 0)
  useEffect(() => {
    const onScroll = () => setScrolled(window.scrollY > 0)
    window.addEventListener('scroll', onScroll, { passive: true })
    return () => window.removeEventListener('scroll', onScroll)
  }, [])
  return scrolled
}
