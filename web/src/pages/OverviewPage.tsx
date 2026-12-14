import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useAlerts } from '../api/alerts'
import { useUsername } from '../api/auth'
import { useServers } from '../api/hub'
import { useFormat } from '../lib/format'
import { TONE_HEX } from '../lib/tones'
import { ActivityPanel } from '../overview/ActivityPanel'
import { AlertsBand } from '../overview/AlertsBand'
import { AttacksSection } from '../overview/AttacksSection'
import { BackupsSection } from '../overview/BackupsSection'
import { NoServers } from '../overview/NoServers'
import { MetricCards } from '../overview/MetricCards'
import { ProjectsSection } from '../overview/ProjectsSection'
import { ResourceChart } from '../overview/ResourceChart'
import { ServerCard } from '../overview/ServerCard'
import { HubError } from '../components/HubError'
import { PixelFlame } from '../components/PixelFlame'
import { Rise } from '../components/Rise'
import { VpnIndicator } from '../components/VpnBadge'

export function OverviewPage() {
  const { t } = useTranslation()
  const format = useFormat()
  const { data: servers, isPending, isError, isFetching, refetch } = useServers()
  const username = useUsername()
  const { data: alerts = [] } = useAlerts()
  const [selectedId, setSelectedId] = useState<string>()

  // A failed refresh keeps the last known servers on screen.
  if (isError && !servers) return <HubError onRetry={() => void refetch()} retrying={isFetching} />
  if (isPending || !servers) return <p className="px-4 py-10 text-muted sm:px-6 lg:px-9">{t('common.loading')}</p>

  const server = servers.find((s) => s.id === selectedId) ?? servers[0]
  const heading = (
    <Rise index={0}>
      <h1 className="text-[26px] leading-[1.3] font-semibold">
        {format.greeting(username)}
      </h1>
    </Rise>
  )

  if (!server)
    return (
      <div className="flex flex-col gap-6 px-4 pt-7 pb-6 sm:px-6 lg:px-9 lg:pt-9">
        {heading}
        <Rise index={1}>
          <NoServers />
        </Rise>
      </div>
    )

  return (
    <div className="flex flex-col gap-6 px-4 pt-7 pb-6 sm:px-6 lg:px-9 lg:pt-9">
      {heading}

      {alerts.length > 0 && (
        <Rise index={1}>
          <AlertsBand alerts={alerts} />
        </Rise>
      )}
      <Rise index={1}>
        <ServerCard server={server} servers={servers} onSelect={setSelectedId} />
      </Rise>
      <Rise index={2}>
        <MetricCards server={server} />
      </Rise>

      <Rise index={3} className="grid grid-cols-1 gap-6 xl:grid-cols-[minmax(0,1fr)_306px]">
        <ResourceChart server={server} />
        <ActivityPanel />
      </Rise>

      <Rise index={4}>
        <ProjectsSection servers={servers} />
      </Rise>
      <Rise index={5}>
        <BackupsSection servers={servers} />
      </Rise>
      <Rise index={6}>
        <AttacksSection />
      </Rise>

      <Rise index={7}>
      <footer className="flex flex-wrap items-center justify-between gap-2 pt-2 text-[11px] text-muted">
        <p className="flex flex-wrap items-center gap-x-2">
          <PixelFlame color={TONE_HEX[server.online ? 'ok' : 'panne']} />
          {t(server.online ? 'overview.agentConnected' : 'overview.agentDisconnected', { version: server.agent_version })}
          <span>· {t('overview.refresh')}</span>
          <VpnIndicator />
        </p>
        <p>{t('overview.serverCount', { count: servers.length })}</p>
      </footer>
      </Rise>
    </div>
  )
}
