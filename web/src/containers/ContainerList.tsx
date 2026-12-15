import { Link } from '@tanstack/react-router'
import { Ellipsis, Play, RotateCw, ScrollText, Square, SquareTerminal, Trash2 } from 'lucide-react'
import { useState } from 'react'
import { Trans, useTranslation } from 'react-i18next'
import { useContainerAction, useContainerStats, useDeleteContainer } from '../api/containers'
import { useServerTerminal } from '../api/terminal'
import type { ContainerAction, ContainerInfo, ContainerPort, ContainerStats } from '../api/types'
import { Dialog } from '../components/Dialog'
import { Menu } from '../components/Dropdown'
import { Panel } from '../components/Panel'
import { StatusPill } from '../components/StatusPill'
import { useApiError } from '../lib/apiError'
import { containerStatus, isUp, logsLink } from '../lib/containers'
import { useFormat } from '../lib/format'
import { CONFIRM, DANGER, SECONDARY } from '../lib/styles'
import { useNow } from '../lib/useNow'
import { openTerminal } from '../terminal/openTerminal'

const bold = { b: <span className="font-medium text-fg" /> }

/** What a row's menu can do besides `ContainerAction`s. */
type RowAction = ContainerAction | 'delete'
/** The actions confirmed first. */
type Confirmed = Exclude<RowAction, 'start'>

/**
 * A server's containers (or some of them), each with its state, what it runs, what it uses while it runs, and its
 * actions. Those of hinoko's own Compose project (`ownCompose`) are not offered for deletion.
 */
export function ContainerList({ serverId, containers, ownCompose }: { serverId: string; containers: ContainerInfo[]; ownCompose: string | null }) {
  const { t } = useTranslation()
  const errorText = useApiError()
  const now = useNow(30_000)
  const act = useContainerAction(serverId)
  const remove = useDeleteContainer(serverId)
  // Measured only while one of them runs; none from an agent too old to measure.
  const { data: stats } = useContainerStats(serverId, containers.some((c) => c.state === 'running'))
  // Stopping, restarting and deleting are confirmed; starting is not.
  const [confirming, setConfirming] = useState<{ container: ContainerInfo; action: Confirmed } | null>(null)
  const run = (container: ContainerInfo, action: ContainerAction) => act.mutate({ container: container.name, action })
  const confirmed = confirming?.action === 'delete' ? remove : act
  const close = () => setConfirming(null)
  const confirm = ({ container, action }: { container: ContainerInfo; action: Confirmed }) =>
    action === 'delete' ? remove.mutate(container, { onSuccess: close }) : act.mutate({ container: container.name, action }, { onSuccess: close })

  return (
    <>
      {act.isError && !confirming && (
        <p role="alert" className="text-panne">
          {errorText(act.error)}
        </p>
      )}
      <Panel className="divide-y divide-line">
        {containers.map((c) => (
          <Row
            key={c.id}
            container={c}
            serverId={serverId}
            now={now}
            stats={stats?.get(c.id)}
            deletable={!isUp(c) && !(ownCompose && c.compose_project === ownCompose)}
            busy={(act.isPending && act.variables?.container === c.name) || (remove.isPending && remove.variables?.id === c.id)}
            onAction={(action) => {
              act.reset()
              remove.reset()
              if (action === 'start') run(c, action)
              else setConfirming({ container: c, action })
            }}
          />
        ))}
      </Panel>
      {confirming && (
        <Dialog
          title={t(`containers.confirm.${confirming.action}Title`, { name: confirming.container.name })}
          onClose={close}
          className="max-w-[460px]"
          footer={
            <>
              <button type="button" className={SECONDARY} onClick={close}>
                {t('common.cancel')}
              </button>
              <button
                type="button"
                className={confirming.action === 'restart' ? CONFIRM : DANGER}
                disabled={confirmed.isPending}
                onClick={() => confirm(confirming)}
              >
                {confirmed.isPending ? t(`containers.pending.${confirming.action}`) : t(`containers.actions.${confirming.action}`)}
              </button>
            </>
          }
        >
          <p>
            <Trans i18nKey={`containers.confirm.${confirming.action}Body`} values={{ name: confirming.container.name }} components={bold} />
          </p>
          {confirmed.isError && (
            <p role="alert" className="mt-3 text-panne">
              {errorText(confirmed.error)}
            </p>
          )}
        </Dialog>
      )}
    </>
  )
}

function Row({
  container: c,
  serverId,
  now,
  stats,
  deletable,
  busy,
  onAction,
}: {
  container: ContainerInfo
  serverId: string
  now: number
  stats: ContainerStats | undefined
  /** Stopped, and not one of hinoko's own. */
  deletable: boolean
  busy: boolean
  onAction: (action: RowAction) => void
}) {
  const { t } = useTranslation()
  const format = useFormat()
  const { status, tone } = containerStatus(c)
  const up = isUp(c)
  const since = up ? c.started_at : (c.finished_at ?? c.created_at)
  const terminal = useServerTerminal(serverId)
  const icon = 'size-[14px]'
  const items = [
    up
      ? { id: 'restart', label: t('containers.actions.restart'), icon: <RotateCw className={icon} strokeWidth={1.75} />, disabled: busy, onSelect: () => onAction('restart') }
      : { id: 'start', label: t('containers.actions.start'), icon: <Play className={icon} strokeWidth={1.75} />, disabled: busy, onSelect: () => onAction('start') },
    ...(up ? [{ id: 'stop', label: t('containers.actions.stop'), icon: <Square className={icon} strokeWidth={1.75} />, disabled: busy, onSelect: () => onAction('stop') }] : []),
    // Docker opens a shell only in a running container.
    ...(c.state === 'running' && terminal
      ? [{ id: 'shell', label: t('containers.actions.shell'), icon: <SquareTerminal className={icon} strokeWidth={1.75} />, onSelect: () => openTerminal(serverId, c.name) }]
      : []),
    ...(deletable ? [{ id: 'delete', label: t('containers.actions.delete'), icon: <Trash2 className={icon} strokeWidth={1.75} />, disabled: busy, onSelect: () => onAction('delete') }] : []),
  ]
  return (
    <div className="flex flex-wrap items-center gap-x-4 gap-y-2 px-4 py-3">
      <div className="min-w-0 flex-1 basis-[220px]">
        <div className="flex min-w-0 items-center gap-2">
          <p className="min-w-0 truncate font-mono text-[12.5px]" title={c.name}>
            {c.name}
          </p>
          <StatusPill tone={tone} flame bare>
            {busy ? t('containers.busy') : t(`containers.status.${status}`, { code: c.exit_code })}
          </StatusPill>
        </div>
        <p className="mt-[2px] truncate text-[11px] text-muted" title={c.image}>
          {c.image}
        </p>
      </div>
      <div className="flex min-w-0 flex-wrap items-center gap-x-4 gap-y-1 text-[11px] text-muted">
        {stats && c.state === 'running' && (
          <>
            {stats.cpu !== null && <span className="tabular-nums">{t('containers.cpu', { value: format.percent(stats.cpu, 1) })}</span>}
            <span className="tabular-nums" title={t('containers.memoryOf', { used: format.bytes(stats.memory), limit: format.bytes(stats.memory_limit) })}>
              {t('containers.memory', { value: format.bytes(stats.memory) })}
            </span>
          </>
        )}
        {c.ports.length > 0 && <span className="font-mono">{c.ports.map(portLabel).join(', ')}</span>}
        {since && (
          <span title={format.dateTime(since)}>
            {up ? t('containers.upSince', { ago: format.ago(since, now) }) : c.finished_at ? t('containers.downSince', { ago: format.ago(since, now) }) : t('containers.createdAgo', { ago: format.ago(since, now) })}
          </span>
        )}
        {c.restart_count > 0 && <span className="text-attention">{t('containers.restarts', { count: c.restart_count })}</span>}
      </div>
      <div className="flex items-center gap-2">
        <Link {...logsLink(serverId, c.name)} className={`${SECONDARY} flex items-center gap-[6px]`}>
          <ScrollText className="size-[12px]" />
          {t('nav.logs')}
        </Link>
        <Menu label={t('common.menu', { name: c.name })} items={items} className="size-[30px] border border-line text-muted hover:text-fg">
          <Ellipsis className="size-[15px]" />
        </Menu>
      </div>
    </div>
  )
}

/** "8080→80/tcp", "53/udp": the published port first, as one reaches it. */
const portLabel = (p: ContainerPort) => `${p.public ? `${p.public}→` : ''}${p.private}${p.protocol === 'tcp' ? '' : `/${p.protocol}`}`
