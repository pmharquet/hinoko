import { Link } from '@tanstack/react-router'
import { Boxes, Layers, RotateCw, ScrollText } from 'lucide-react'
import { type ReactNode, useEffect, useState } from 'react'
import { Trans, useTranslation } from 'react-i18next'
import { usePruneImages, useProjectContainers, useRestartProject, useServerContainers } from '../api/containers'
import type { ContainerList as List, ProjectSummary, ServerSummary } from '../api/types'
import { Dialog } from '../components/Dialog'
import { DocsLink } from '../components/DocsLink'
import { Panel } from '../components/Panel'
import { useApiError } from '../lib/apiError'
import { logsLink } from '../lib/containers'
import { useFormat } from '../lib/format'
import { BUTTON, DANGER, SECONDARY } from '../lib/styles'
import { ContainerList } from './ContainerList'

/** The server's Docker containers, with their actions, and a way to delete its unused images. */
export function ServerContainers({ server }: { server: ServerSummary }) {
  const { t } = useTranslation()
  const { data, error } = useServerContainers(server.id, server.online)
  const [pruning, setPruning] = useState(false)
  return (
    <section className="flex flex-col gap-4">
      <Header count={data?.containers.length}>
        <button type="button" className={`${SECONDARY} flex items-center gap-2`} disabled={!server.online || !data?.docker} onClick={() => setPruning(true)}>
          <Layers className="size-[12px]" />
          {t('containers.prune.open')}
        </button>
        <Link {...logsLink(server.id)} className={`${SECONDARY} flex items-center gap-2`}>
          <ScrollText className="size-[12px]" />
          {t('containers.openLogs')}
        </Link>
      </Header>
      <Body online={server.online} data={data} error={error} empty={t('containers.emptyServer')}>
        {data && <ContainerList serverId={server.id} containers={data.containers} ownCompose={data.own_compose} />}
      </Body>
      {pruning && <PruneDialog server={server} onClose={() => setPruning(false)} />}
    </section>
  )
}

/** Confirms, then deletes the server's images that no container uses, and tells the space it freed. */
function PruneDialog({ server, onClose }: { server: ServerSummary; onClose: () => void }) {
  const { t } = useTranslation()
  const errorText = useApiError()
  const format = useFormat()
  const prune = usePruneImages(server.id)
  const freed = prune.data?.space
  return (
    <Dialog
      title={t('containers.prune.title', { name: server.name })}
      onClose={onClose}
      className="max-w-[480px]"
      footer={
        prune.isSuccess ? (
          <button type="button" className={SECONDARY} onClick={onClose}>
            {t('common.close')}
          </button>
        ) : (
          <>
            <button type="button" className={SECONDARY} onClick={onClose}>
              {t('common.cancel')}
            </button>
            <button type="button" className={DANGER} disabled={prune.isPending} onClick={() => prune.mutate()}>
              {prune.isPending ? t('containers.prune.pending') : t('containers.prune.confirm')}
            </button>
          </>
        )
      }
    >
      {freed === undefined ? (
        <p>{t('containers.prune.body')}</p>
      ) : (
        <p role="status">{freed > 0 ? t('containers.prune.freed', { size: format.bytes(freed) }) : t('containers.prune.nothing')}</p>
      )}
      {prune.isError && (
        <p role="alert" className="mt-3 text-panne">
          {errorText(prune.error)}
        </p>
      )}
    </Dialog>
  )
}

/**
 * The containers Docker Compose started from the project's folder, and a way to restart them all.
 * `confirmOnMount`: open the restart confirmation on arrival (from the palette); `onConfirmed` once it was handled.
 */
export function ProjectContainers({
  project,
  server,
  confirmOnMount,
  onConfirmed,
}: {
  project: ProjectSummary
  server: ServerSummary | undefined
  confirmOnMount?: boolean
  onConfirmed?: () => void
}) {
  const { t } = useTranslation()
  const online = !!server?.online
  const { data, error } = useProjectContainers(project.id, online)
  const [confirming, setConfirming] = useState(false)
  const count = data?.containers.length ?? 0
  // Asked from outside, also while already on this page: once the containers are known, or dropped if it cannot be honoured.
  const known = !!data || !!error || !online
  const asked = !!confirmOnMount && known && count > 0
  useEffect(() => {
    if (confirmOnMount && known && count === 0) onConfirmed?.()
  }, [confirmOnMount, known, count, onConfirmed])
  const close = () => {
    setConfirming(false)
    if (confirmOnMount) onConfirmed?.()
  }

  return (
    <section className="flex flex-col gap-4">
      <Header count={data?.containers.length}>
        <button type="button" className={`${SECONDARY} flex items-center gap-2`} disabled={count === 0} onClick={() => setConfirming(true)}>
          <RotateCw className="size-[12px]" />
          {t('containers.restartAll')}
        </button>
      </Header>
      <Body online={online} data={data} error={error} empty={t('containers.emptyProject', { path: project.path })}>
        {data && server && <ContainerList serverId={server.id} containers={data.containers} ownCompose={data.own_compose} />}
      </Body>
      {(confirming || asked) && <RestartDialog project={project} count={count} onClose={close} />}
    </section>
  )
}

function Header({ count, children }: { count: number | undefined; children: ReactNode }) {
  const { t } = useTranslation()
  return (
    <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
      <h2 className="text-[14px] font-medium">{t('containers.title')}</h2>
      {!!count && <span className="text-[11px] text-muted">{count}</span>}
      <span className="flex-1" />
      {children}
    </div>
  )
}

/** The list, or why there is none. */
function Body({ online, data, error, empty, children }: { online: boolean; data: List | undefined; error: Error | null; empty: string; children: ReactNode }) {
  const { t } = useTranslation()
  const errorText = useApiError()
  if (!online) return <p className="text-muted">{t('containers.serverOffline')}</p>
  if (!data)
    return error ? (
      <p role="alert" className="text-panne">
        {errorText(error)}
      </p>
    ) : (
      <p className="text-muted">{t('common.loading')}</p>
    )
  if (!data.docker) return <NoDocker />
  if (data.containers.length === 0) return <Empty title={t('containers.empty')} hint={empty} />
  return children
}

export function Empty({ title, hint }: { title: string; hint: ReactNode }) {
  return (
    <Panel className="flex items-start gap-3 px-[18px] py-[18px] sm:items-center">
      <Boxes className="size-5 shrink-0 text-muted" strokeWidth={1.5} />
      <div className="min-w-0 flex-1">
        <p className="font-medium">{title}</p>
        <p className="mt-[2px] text-muted">{hint}</p>
      </div>
    </Panel>
  )
}

/** The agent can't reach the server's Docker. */
export function NoDocker() {
  const { t } = useTranslation()
  return (
    <Empty
      title={t('containers.noDocker')}
      hint={
        <>
          {t('containers.noDockerHint')} <DocsLink section="containers" />
        </>
      }
    />
  )
}

function RestartDialog({ project, count, onClose }: { project: ProjectSummary; count: number; onClose: () => void }) {
  const { t } = useTranslation()
  const errorText = useApiError()
  const restart = useRestartProject(project.id)
  return (
    <Dialog
      title={t('containers.confirm.restartTitle', { name: project.name })}
      onClose={onClose}
      className="max-w-[480px]"
      footer={
        <>
          <button type="button" className={SECONDARY} onClick={onClose}>
            {t('common.cancel')}
          </button>
          <button type="button" className={`${BUTTON} py-[6px] text-[12px]`} disabled={restart.isPending} onClick={() => restart.mutate(undefined, { onSuccess: onClose })}>
            {restart.isPending ? t('containers.pending.restart') : t('containers.actions.restart')}
          </button>
        </>
      }
    >
      <p>
        <Trans i18nKey="containers.confirm.restartAllBody" count={count} values={{ name: project.name }} components={{ b: <span className="font-medium text-fg" /> }} />
      </p>
      {restart.isError && (
        <p role="alert" className="mt-3 text-panne">
          {errorText(restart.error)}
        </p>
      )}
    </Dialog>
  )
}
