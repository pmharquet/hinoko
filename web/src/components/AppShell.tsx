import { Outlet, useRouterState } from '@tanstack/react-router'
import { useEffect, useState } from 'react'
import { useLiveUpdates, useServers } from '../api/hub'
import { useWorkspaceName } from '../api/settings'
import { useScrollLock } from '../lib/useScrollLock'
import { TerminalHost } from '../terminal/TerminalHost'
import { BootSplash } from './BootSplash'
import { CommandPalette } from './CommandPalette'
import { Particles } from './Particles'
import { Sidebar } from './Sidebar'
import { Topbar } from './Topbar'

export function AppShell() {
  const { data: servers, isError } = useServers()
  useLiveUpdates(servers !== undefined)
  const workspace = useWorkspaceName()
  useEffect(() => {
    document.title = `${workspace} · hinoko`
  }, [workspace])

  // Below `lg` the sidebar is a drawer. It stays open only on the page where
  // it was opened, so navigating closes it.
  const path = useRouterState({ select: (s) => s.location.pathname })
  const [openOn, setOpenOn] = useState<string | null>(null)
  const menuOpen = openOn === path
  const setMenuOpen = (open: boolean) => setOpenOn(open ? path : null)
  useEffect(() => {
    if (!menuOpen) return
    const onKey = (e: KeyboardEvent) => e.key === 'Escape' && setOpenOn(null)
    window.addEventListener('keydown', onKey)
    // The drawer only exists below `lg`: close it if the window grows past that.
    const desktop = window.matchMedia('(min-width: 1024px)')
    const onResize = () => desktop.matches && setOpenOn(null)
    desktop.addEventListener('change', onResize)
    return () => {
      window.removeEventListener('keydown', onKey)
      desktop.removeEventListener('change', onResize)
    }
  }, [menuOpen])
  useScrollLock(menuOpen)

  // ⌘K on Apple, Ctrl+K elsewhere (both accepted) toggles the command palette.
  const [paletteOpen, setPaletteOpen] = useState(false)
  const openPalette = () => {
    setOpenOn(null)
    setPaletteOpen(true)
  }
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key.toLowerCase() !== 'k' || !(e.metaKey || e.ctrlKey) || e.altKey || e.shiftKey) return
      e.preventDefault()
      setOpenOn(null)
      setPaletteOpen((open) => !open)
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [])

  return (
    <div className="flex min-h-screen">
      <BootSplash servers={servers} failed={isError} />
      <Sidebar servers={servers} open={menuOpen} onSearch={openPalette} />
      {paletteOpen && <CommandPalette servers={servers} onClose={() => setPaletteOpen(false)} />}
      <TerminalHost servers={servers} />
      {menuOpen && (
        <div aria-hidden="true" className="fixed inset-0 z-30 touch-none bg-black/60 lg:hidden" onClick={() => setMenuOpen(false)} />
      )}
      <main className="relative min-w-0 flex-1 overflow-clip">
        <Particles className="pointer-events-none absolute inset-x-0 top-0 h-[420px] w-full opacity-45 [filter:hue-rotate(-12deg)_saturate(2.6)_sepia(1)] [mask-image:linear-gradient(180deg,#000,transparent)]" />
        <div className="relative">
          <Topbar servers={servers} failed={isError} menuOpen={menuOpen} onToggleMenu={() => setMenuOpen(!menuOpen)} />
          <div className="mx-auto max-w-[1220px]">
            <Outlet />
          </div>
        </div>
      </main>
    </div>
  )
}
