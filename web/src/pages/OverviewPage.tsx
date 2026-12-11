import { useState } from 'react'
import { useUsername } from '../api/auth'
import { demoProjects } from '../api/demo'
import { useServers } from '../api/hub'
import { greeting } from '../lib/format'
import { TONE_HEX } from '../lib/tones'
import { ActivityPanel } from '../overview/ActivityPanel'
import { MetricCards } from '../overview/MetricCards'
import { ProjectsSection } from '../overview/ProjectsSection'
import { ResourceChart } from '../overview/ResourceChart'
import { ServerCard } from '../overview/ServerCard'
import { PixelFlame } from '../components/PixelFlame'
import { Rise } from '../components/Rise'
import { StatusPill } from '../components/StatusPill'
import { VpnIndicator } from '../components/VpnBadge'

export function OverviewPage() {
  const { data, isPending } = useServers()
  const username = useUsername()
  const [selectedId, setSelectedId] = useState<string>()

  if (isPending || !data) return <p className="px-4 py-10 text-muted sm:px-6 lg:px-9">Chargement…</p>

  const server = data.servers.find((s) => s.id === selectedId) ?? data.servers[0]
  const online = demoProjects.filter((p) => p.status === 'online').length
  const idle = demoProjects.filter((p) => p.status === 'idle').length
  const days = Math.floor((server.latest?.uptime_secs ?? 0) / 86_400)

  return (
    <div className="flex flex-col gap-6 px-4 pt-7 pb-6 sm:px-6 lg:px-9 lg:pt-9">
      <Rise index={0} className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-[26px] leading-[1.3] font-semibold">
            {greeting()} {username}
          </h1>
          <p className="mt-2 text-[11px] text-muted">
            Tout brûle bien depuis {days} jours · {online} projets en ligne, {idle} en veille.
          </p>
        </div>
        {data.demo && (
          <span className="rounded-md border border-line bg-panel px-3 py-[6px]">
            <StatusPill tone="braise" bare>
              <span className="font-normal text-muted">Données de démo</span>
            </StatusPill>
          </span>
        )}
      </Rise>

      <Rise index={1}>
        <ServerCard server={server} servers={data.servers} onSelect={setSelectedId} />
      </Rise>
      <Rise index={2}>
        <MetricCards server={server} demo={data.demo} />
      </Rise>

      <Rise index={3} className="grid grid-cols-1 gap-6 xl:grid-cols-[minmax(0,1fr)_306px]">
        <ResourceChart server={server} demo={data.demo} />
        <ActivityPanel />
      </Rise>

      <Rise index={4}>
        <ProjectsSection />
      </Rise>

      <Rise index={5}>
      <footer className="flex flex-wrap items-center justify-between gap-2 pt-2 text-[11px] text-muted">
        <p className="flex flex-wrap items-center gap-x-2">
          <PixelFlame color={TONE_HEX[server.online ? 'ok' : 'panne']} />
          Agent v{server.agent_version} {server.online ? 'connecté' : 'déconnecté'}
          <span>· Actualisation toutes les 5 secondes</span>
          <VpnIndicator />
        </p>
        <p>{data.demo ? 'Interface de démonstration' : `${data.servers.length} serveur${data.servers.length > 1 ? 's' : ''}`}</p>
      </footer>
      </Rise>
    </div>
  )
}
