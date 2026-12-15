import { Link, useNavigate, useParams } from '@tanstack/react-router'
import { ArrowLeft } from 'lucide-react'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useServers } from '../api/hub'
import { useProjects } from '../api/projects'
import { HubError } from '../components/HubError'
import { ServerContainers } from '../containers/ContainerSections'
import { Rise } from '../components/Rise'
import { byActivity } from '../lib/projectStatus'
import { MetricCards } from '../overview/MetricCards'
import { ResourceChart } from '../overview/ResourceChart'
import { ServerCard } from '../overview/ServerCard'
import { AddProjectDialog } from '../projects/AddProjectDialog'
import { AddProjectButton, NoProjects, ProjectGrid } from '../projects/ProjectGrid'
import { ProxyPanel } from '../proxy/ProxyPanel'
import { ProjectUsage } from '../servers/ProjectUsage'
import { SecurityChecklist } from '../servers/SecurityChecklist'
import { ServerResources } from '../servers/ServerResources'
import { ServerMenu } from '../servers/ServerMenu'

/** Route component of `/serveurs/$serverId`: remounts the page when the server changes. */
export function ServerPage() {
  const { serverId } = useParams({ strict: false })
  return serverId ? <ServerView key={serverId} id={serverId} /> : null
}

function ServerView({ id }: { id: string }) {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const { data: servers, isError, isFetching, refetch } = useServers()
  const { data: projects = [] } = useProjects()
  const [adding, setAdding] = useState(false)

  if (isError && !servers) return <HubError onRetry={() => void refetch()} retrying={isFetching} />
  if (!servers) return <p className="px-4 py-10 text-muted sm:px-6 lg:px-9">{t('common.loading')}</p>

  const server = servers.find((s) => s.id === id)
  const back = (
    <Link to="/serveurs" className="flex items-center gap-2 self-start text-[11.5px] text-muted transition-colors hover:text-fg">
      <ArrowLeft className="size-[13px]" />
      {t('common.allServers')}
    </Link>
  )
  if (!server)
    return (
      <div className="flex flex-col gap-4 px-4 pt-7 pb-10 sm:px-6 lg:px-9 lg:pt-9">
        {back}
        <p className="text-muted">{t('servers.notFound')}</p>
      </div>
    )

  const own = projects.filter((p) => p.server_id === server.id).sort(byActivity)

  return (
    <div className="flex flex-col gap-6 px-4 pt-7 pb-10 sm:px-6 lg:px-9 lg:pt-9">
      <Rise index={0} className="flex items-center gap-3">
        {back}
        <span className="flex-1" />
        <ServerMenu server={server} onRemoved={() => void navigate({ to: '/serveurs' })} />
      </Rise>
      <Rise index={1}>
        <ServerCard heading server={server} servers={servers} onSelect={(serverId) => void navigate({ to: '/serveurs/$serverId', params: { serverId } })} />
      </Rise>
      <Rise index={2}>
        <MetricCards server={server} />
      </Rise>
      <Rise index={3}>
        <ResourceChart server={server} />
      </Rise>
      <Rise index={4}>
        <ServerResources server={server} />
      </Rise>
      <Rise index={5}>
        <ProjectUsage server={server} />
      </Rise>
      <Rise index={6} className="flex flex-col gap-4">
        <div className="flex items-center gap-2">
          <h2 className="text-[14px] font-medium">{t('nav.projects')}</h2>
          {own.length > 0 && <span className="text-[11px] text-muted">{own.length}</span>}
          <span className="flex-1" />
          {own.length > 0 && server.online && <AddProjectButton onClick={() => setAdding(true)} />}
        </div>
        {own.length === 0 ? (
          server.online ? (
            <NoProjects onAdd={() => setAdding(true)} hint={t('servers.noProjectsHint', { name: server.name })} />
          ) : (
            <p className="text-muted">{t('servers.noProjectsOffline')}</p>
          )
        ) : (
          <ProjectGrid projects={own} servers={servers} showServer={false} />
        )}
      </Rise>
      <Rise index={7}>
        <ProxyPanel server={server} />
      </Rise>
      <Rise index={8}>
        <SecurityChecklist server={server} />
      </Rise>
      <Rise index={9}>
        <ServerContainers server={server} />
      </Rise>
      {adding && <AddProjectDialog serverId={server.id} onClose={() => setAdding(false)} />}
    </div>
  )
}
