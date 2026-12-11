import { Outlet } from '@tanstack/react-router'
import { useLiveUpdates, useServers } from '../api/hub'
import { Particles } from './Particles'
import { Sidebar } from './Sidebar'
import { Topbar } from './Topbar'

export function AppShell() {
  const { data } = useServers()
  useLiveUpdates(data !== undefined && !data.demo)

  return (
    <div className="mx-auto flex min-h-screen max-w-[1600px]">
      <Sidebar state={data} />
      <main className="relative min-w-0 flex-1 overflow-clip">
        <Particles className="pointer-events-none absolute inset-x-0 top-0 h-[420px] opacity-45 [mask-image:linear-gradient(180deg,#000,transparent)]" />
        <div className="relative">
          <Topbar state={data} />
          <Outlet />
        </div>
      </main>
    </div>
  )
}
