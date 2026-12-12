import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useServers } from '../api/hub'
import { useProjects } from '../api/projects'
import { Dropdown } from '../components/Dropdown'
import { HubError } from '../components/HubError'
import { PixelFlame } from '../components/PixelFlame'
import { Rise } from '../components/Rise'
import { byActivity } from '../lib/projectStatus'
import { TONE_HEX } from '../lib/tones'
import { AddProjectDialog } from '../projects/AddProjectDialog'
import { AddProjectButton, NoProjects, ProjectGrid } from '../projects/ProjectGrid'

const ALL = ''

export function ProjectsPage() {
  const { t } = useTranslation()
  const { data: servers = [] } = useServers()
  const { data: projects, isError, isFetching, refetch } = useProjects()
  const [serverId, setServerId] = useState(ALL)
  const [adding, setAdding] = useState(false)

  if (isError && !projects) return <HubError onRetry={() => void refetch()} retrying={isFetching} />
  if (!projects) return <p className="px-4 py-10 text-muted sm:px-6 lg:px-9">{t('common.loading')}</p>

  const shown = projects.filter((p) => serverId === ALL || p.server_id === serverId).sort(byActivity)
  const filtering = servers.length > 1 && projects.length > 0

  return (
    <div className="flex flex-col gap-6 px-4 pt-7 pb-10 sm:px-6 lg:px-9 lg:pt-9">
      <Rise index={0} className="flex flex-wrap items-center gap-3">
        <h1 className="text-[26px] leading-[1.3] font-semibold">{t('nav.projects')}</h1>
        {projects.length > 0 && <span className="text-muted">{projects.length}</span>}
        <span className="flex-1" />
        {filtering && (
          <Dropdown
            label={t('projects.filter')}
            value={serverId}
            onChange={setServerId}
            options={[
              { value: ALL, label: t('projects.allServers') },
              ...servers.map((s) => ({ value: s.id, label: s.name, icon: <PixelFlame color={TONE_HEX[s.online ? 'ok' : 'panne']} /> })),
            ]}
            className="rounded-md border border-line px-3 py-[7px] hover:bg-[#23252c]"
          />
        )}
        {projects.length > 0 && <AddProjectButton onClick={() => setAdding(true)} />}
      </Rise>
      <Rise index={1}>
        {projects.length === 0 ? (
          <NoProjects onAdd={() => setAdding(true)} />
        ) : shown.length === 0 ? (
          <p className="text-muted">{t('projects.noneOnServer')}</p>
        ) : (
          <ProjectGrid projects={shown} servers={servers} showServer={servers.length > 1} />
        )}
      </Rise>
      {adding && <AddProjectDialog serverId={serverId || undefined} onClose={() => setAdding(false)} />}
    </div>
  )
}
