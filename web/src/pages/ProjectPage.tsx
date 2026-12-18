import { Link, useNavigate } from '@tanstack/react-router'
import { ArrowLeft, GitCommitHorizontal } from 'lucide-react'
import { lazy, type ReactNode, Suspense } from 'react'
import { useTranslation } from 'react-i18next'
import { useServers } from '../api/hub'
import { useCommits, useProjects } from '../api/projects'
import type { ProjectSummary, ServerSummary } from '../api/types'
import { ProjectAppsPanel } from '../apps/AppsPanel'
import { DocsLink } from '../components/DocsLink'
import { HubError } from '../components/HubError'
import { Panel } from '../components/Panel'
import { ProjectContainers } from '../containers/ContainerSections'
import { DatabasesPanel } from '../databases/DatabasesPanel'
import { Rise } from '../components/Rise'
import { StatusPill } from '../components/StatusPill'
import { BackupPanel } from '../backups/BackupPanel'
import { useApiError } from '../lib/apiError'
import { useFormat } from '../lib/format'
import { projectStatus, stackOf } from '../lib/projectStatus'
import { useNow } from '../lib/useNow'
import { Monogram } from '../projects/ProjectCard'
import { DomainsPanel } from '../domains/DomainsPanel'
import { GatePanel } from '../gate/GatePanel'
import { ProjectMenu } from '../projects/ProjectMenu'
import { DeployPanel } from '../projects/DeployPanel'
import { ProjectUsagePanel } from '../projects/ProjectUsagePanel'
import { VersionLabel } from '../projects/VersionLabel'
import { VersionPanel } from '../projects/VersionPanel'

// Out of the page's chunk: AI workspaces are for few projects.
const WorkspacesPanel = lazy(() => import('../ai/WorkspacesPanel'))

/** `confirmDeploy`, `confirmRestart`, `confirmBackup`: open the deployment, restart or backup confirmation on arrival; `onConfirmed` is called once it did. */
export function ProjectPage({
  id,
  confirmDeploy,
  confirmRestart,
  confirmBackup,
  onConfirmed,
}: {
  id: string
  confirmDeploy?: boolean
  confirmRestart?: boolean
  confirmBackup?: boolean
  onConfirmed?: () => void
}) {
  const { t } = useTranslation()
  const format = useFormat()
  const navigate = useNavigate()
  const { data: servers = [] } = useServers()
  const { data: projects, isError, isFetching, refetch } = useProjects()

  if (isError && !projects) return <HubError onRetry={() => void refetch()} retrying={isFetching} />
  if (!projects) return <p className="px-4 py-10 text-muted sm:px-6 lg:px-9">{t('common.loading')}</p>

  const project = projects.find((p) => p.id === id)
  const back = (
    <Link to="/projets" className="flex items-center gap-2 self-start text-[11.5px] text-muted transition-colors hover:text-fg">
      <ArrowLeft className="size-[13px]" />
      {t('projects.all')}
    </Link>
  )
  if (!project)
    return (
      <div className="flex flex-col gap-4 px-4 pt-7 pb-10 sm:px-6 lg:px-9 lg:pt-9">
        {back}
        <p className="text-muted">{t('projects.notFound')}</p>
      </div>
    )

  const server = servers.find((s) => s.id === project.server_id)
  const { status, tone } = projectStatus(project, server)
  // A folder without git: no versions, commits or remote.
  const git = project.kind === 'git'
  const remote = project.repo?.remote_url

  return (
    <div className="flex flex-col gap-6 px-4 pt-7 pb-10 sm:px-6 lg:px-9 lg:pt-9">
      <Rise index={0}>{back}</Rise>
      <Rise index={1}>
        <Panel className="flex flex-col gap-5 px-5 py-[18px]">
          <div className="flex items-center gap-[14px]">
            <Monogram name={project.name} large />
            <div className="min-w-0 flex-1">
              <div className="flex min-w-0 flex-wrap items-center gap-x-3 gap-y-1">
                <h1 className="min-w-0 truncate text-[18px] leading-[1.3] font-semibold">{project.name}</h1>
                <StatusPill tone={tone} flame>
                  {t(`projectStatus.${status}`)}
                </StatusPill>
              </div>
              <p className="mt-[2px] truncate font-mono text-[11.5px] text-muted" title={project.path}>
                {project.path}
              </p>
            </div>
            <ProjectMenu project={project} open={false} onRemoved={() => void navigate({ to: '/projets' })} />
          </div>
          <div className="grid grid-cols-2 gap-4 border-t border-line pt-4 sm:grid-cols-3 lg:grid-cols-5">
            <Fact label={t('common.server')}>
              {server ? (
                <Link to="/serveurs/$serverId" params={{ serverId: server.id }} className="hover:text-braise">
                  {server.name}
                </Link>
              ) : (
                '—'
              )}
            </Fact>
            <Fact label={git ? t('version.title') : t('common.type')}>
              <VersionLabel project={project} />
            </Fact>
            <Fact label={t('project.stack')}>{stackOf(project) ?? '—'}</Fact>
            {git && (
              <Fact label={t('project.remote')} wide>
                {remote ? (
                  /^https?:\/\//.test(remote) ? (
                    <a href={remote} target="_blank" rel="noreferrer noopener" className="hover:text-braise" title={remote}>
                      {remote.replace(/^https?:\/\//, '')}
                    </a>
                  ) : (
                    <span title={remote}>{remote}</span>
                  )
                ) : (
                  <span className="text-muted">{t('project.noRemote')}</span>
                )}
              </Fact>
            )}
            <Fact label={t('project.added')}>{format.date(project.created_at)}</Fact>
          </div>
        </Panel>
      </Rise>

      {project.state === 'failed' && (
        <Rise index={2}>
          <Panel className="flex flex-col gap-2 border-panne/40 px-5 py-4">
            <p className="font-medium text-panne">{t('project.gitOutput')}</p>
            {project.error && <pre className="overflow-x-auto font-mono text-[11.5px] whitespace-pre-wrap text-muted">{project.error}</pre>}
            <p className="text-[11.5px] text-muted">{t('project.cloneFailedHint')}</p>
          </Panel>
        </Rise>
      )}
      {project.state === 'ready' && !project.found && (
        <Rise index={2}>
          <Panel className="border-attention/40 px-5 py-4 text-attention">
            {git ? (
              <>
                {t('project.missing')} <DocsLink section="projectNotFound" />
              </>
            ) : (
              t('project.missingFolder')
            )}
          </Panel>
        </Rise>
      )}

      {project.state !== 'cloning' && git && (
        <Rise index={3}>
          <VersionPanel project={project} server={server} />
        </Rise>
      )}

      {project.state !== 'cloning' && (
        <Rise index={4}>
          <DeployPanel project={project} server={server} confirmOnMount={confirmDeploy} onConfirmed={onConfirmed} />
        </Rise>
      )}

      {project.state !== 'cloning' && (
        <Rise index={5}>
          <ProjectContainers project={project} server={server} confirmOnMount={confirmRestart} onConfirmed={onConfirmed} />
        </Rise>
      )}

      {project.state !== 'cloning' && (
        <Rise index={6}>
          <ProjectUsagePanel project={project} server={server} />
        </Rise>
      )}

      <Rise index={7}>
        <DomainsPanel project={project} server={server} />
      </Rise>

      <Rise index={8}>
        <GatePanel project={project} />
      </Rise>

      <Rise index={9}>
        <ProjectAppsPanel project={project} />
      </Rise>

      {project.state !== 'cloning' && (
        <Rise index={10}>
          <BackupPanel project={project} server={server} confirmOnMount={confirmBackup} onConfirmed={onConfirmed} />
        </Rise>
      )}

      {project.state === 'ready' && (
        <Rise index={11}>
          <DatabasesPanel project={project} server={server} />
        </Rise>
      )}

      {git && (
        <Rise index={12}>
          <Commits project={project} server={server} />
        </Rise>
      )}

      {git && project.state !== 'cloning' && (
        <Rise index={13}>
          <Suspense fallback={null}>
            <WorkspacesPanel project={project} server={server} />
          </Suspense>
        </Rise>
      )}
    </div>
  )
}

function Commits({ project, server }: { project: ProjectSummary; server: ServerSummary | undefined }) {
  const { t } = useTranslation()
  const format = useFormat()
  const errorText = useApiError()
  const now = useNow(30_000)
  const readable = project.state === 'ready' && project.found && !!server?.online
  const { data: commits, error, isPending } = useCommits(project, readable)

  let body: ReactNode
  if (project.state === 'cloning') body = <p className="px-5 py-4 text-muted">{t('projects.cloningHint')}</p>
  else if (!readable) body = <p className="px-5 py-4 text-muted">{server?.online ? t('project.commitsUnavailable') : t('project.commitsOffline')}</p>
  else if (error) body = <p role="alert" className="px-5 py-4 text-panne">{errorText(error)}</p>
  else if (isPending) body = <p className="px-5 py-4 text-muted">{t('common.loading')}</p>
  else if (commits.length === 0) body = <p className="px-5 py-4 text-muted">{t('projects.noCommit')}</p>
  else
    body = (
      <ol className="flex flex-col">
        {commits.map((c) => (
          <li key={c.sha} className="flex items-center gap-3 border-t border-line px-5 py-[11px] first:border-t-0">
            <GitCommitHorizontal aria-hidden="true" className="size-[14px] shrink-0 text-muted" />
            <div className="min-w-0 flex-1">
              <p className="truncate" title={c.summary}>
                {c.summary}
              </p>
              <p className="truncate text-[11px] text-muted">
                {c.author} · <time dateTime={c.at} title={format.dateTime(c.at)}>{format.ago(c.at, now)}</time>
              </p>
            </div>
            <code className="shrink-0 font-mono text-[11px] text-muted">{c.sha.slice(0, 7)}</code>
          </li>
        ))}
      </ol>
    )

  return (
    <section className="flex flex-col gap-4">
      <h2 className="text-[14px] font-medium">{t('project.commits')}</h2>
      <Panel>{body}</Panel>
    </section>
  )
}

function Fact({ label, children, wide }: { label: string; children: ReactNode; wide?: boolean }) {
  return (
    <div className={`min-w-0 ${wide ? 'col-span-2 sm:col-span-1' : ''}`}>
      <p className="text-[11px] text-muted uppercase">{label}</p>
      <div className="mt-[2px] truncate">{children}</div>
    </div>
  )
}
