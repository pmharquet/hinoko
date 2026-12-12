import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useLatestDeployments } from '../api/deployments'
import { useProjects } from '../api/projects'
import { HubError } from '../components/HubError'
import { Panel } from '../components/Panel'
import { Rise } from '../components/Rise'
import { DeploymentRow } from '../projects/DeployPanel'

/** The latest deployments of every project, live. */
export function DeploymentsPage() {
  const { t } = useTranslation()
  const { data: deployments, isError, isFetching, refetch } = useLatestDeployments()
  const { data: projects = [] } = useProjects()
  // `undefined`: follow the running deployment, if any; `null`: none open.
  const [open, setOpen] = useState<string | null>()

  if (isError && !deployments) return <HubError onRetry={() => void refetch()} retrying={isFetching} />
  const running = deployments?.filter((d) => d.status === 'running') ?? []
  const shown = open === undefined ? running[0]?.id : open

  return (
    <div className="flex flex-col gap-6 px-4 pt-7 pb-10 sm:px-6 lg:px-9 lg:pt-9">
      <Rise index={0} className="flex flex-wrap items-center gap-3">
        <h1 className="text-[26px] leading-[1.3] font-semibold">{t('nav.deployments')}</h1>
        {running.length > 0 && <span className="text-encours">{t('deploy.runningCount', { count: running.length })}</span>}
      </Rise>
      <Rise index={1}>
        <Panel>
          {!deployments ? (
            <p className="px-5 py-4 text-muted">{t('common.loading')}</p>
          ) : deployments.length === 0 ? (
            <p className="px-5 py-4 text-muted">{t('deploy.noneAnywhere')}</p>
          ) : (
            <ol className="flex flex-col">
              {deployments.map((d) => (
                <DeploymentRow
                  key={d.id}
                  deployment={d}
                  project={projects.find((p) => p.id === d.project_id)}
                  open={shown === d.id}
                  onToggle={() => setOpen(shown === d.id ? null : d.id)}
                />
              ))}
            </ol>
          )}
        </Panel>
      </Rise>
    </div>
  )
}
