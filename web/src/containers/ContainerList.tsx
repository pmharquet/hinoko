import { Link } from '@tanstack/react-router'
import { Ellipsis, Play, RotateCw, ScrollText, Square } from 'lucide-react'
import { useState } from 'react'
import { Trans, useTranslation } from 'react-i18next'
import { useContainerAction } from '../api/containers'
import type { ContainerAction, ContainerInfo, ContainerPort } from '../api/types'
import { Dialog } from '../components/Dialog'
import { Menu } from '../components/Dropdown'
import { Panel } from '../components/Panel'
import { StatusPill } from '../components/StatusPill'
import { useApiError } from '../lib/apiError'
import { containerStatus, isUp, logsLink } from '../lib/containers'
import { useFormat } from '../lib/format'
import { BUTTON, DANGER, SECONDARY } from '../lib/styles'
import { useNow } from '../lib/useNow'

const bold = { b: <span className="font-medium text-fg" /> }

/** A server's containers (or some of them), each with its state, what it runs, and its actions. */
export function ContainerList({ serverId, containers }: { serverId: string; containers: ContainerInfo[] }) {
  const { t } = useTranslation()
  const errorText = useApiError()
  const now = useNow(30_000)
  const act = useContainerAction(serverId)
  // Stopping and restarting are confirmed; starting is not.
  const [confirming, setConfirming] = useState<{ container: ContainerInfo; action: 'stop' | 'restart' } | null>(null)
  const run = (container: ContainerInfo, action: ContainerAction) => act.mutate({ container: container.name, action })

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
            busy={act.isPending && act.variables?.container === c.name}
            onAction={(action) => {
              act.reset()
              if (action === 'start') run(c, action)
              else setConfirming({ container: c, action })
            }}
          />
        ))}
      </Panel>
      {confirming && (
        <Dialog
          title={t(`containers.confirm.${confirming.action}Title`, { name: confirming.container.name })}
          onClose={() => setConfirming(null)}
          className="max-w-[460px]"
          footer={
            <>
              <button type="button" className={SECONDARY} onClick={() => setConfirming(null)}>
                {t('common.cancel')}
              </button>
              <button
                type="button"
                className={confirming.action === 'stop' ? DANGER : `${BUTTON} py-[6px] text-[12px]`}
                disabled={act.isPending}
                onClick={() => act.mutate({ container: confirming.container.name, action: confirming.action }, { onSuccess: () => setConfirming(null) })}
              >
                {act.isPending ? t(`containers.pending.${confirming.action}`) : t(`containers.actions.${confirming.action}`)}
              </button>
            </>
          }
        >
          <p>
            <Trans i18nKey={`containers.confirm.${confirming.action}Body`} values={{ name: confirming.container.name }} components={bold} />
          </p>
          {act.isError && (
            <p role="alert" className="mt-3 text-panne">
              {errorText(act.error)}
            </p>
          )}
        </Dialog>
      )}
    </>
  )
}

function Row({ container: c, serverId, now, busy, onAction }: { container: ContainerInfo; serverId: string; now: number; busy: boolean; onAction: (action: ContainerAction) => void }) {
  const { t } = useTranslation()
  const format = useFormat()
  const { status, tone } = containerStatus(c)
  const up = isUp(c)
  const since = up ? c.started_at : (c.finished_at ?? c.created_at)
  const icon = 'size-[14px]'
  const items = [
    up
      ? { id: 'restart', label: t('containers.actions.restart'), icon: <RotateCw className={icon} strokeWidth={1.75} />, disabled: busy, onSelect: () => onAction('restart') }
      : { id: 'start', label: t('containers.actions.start'), icon: <Play className={icon} strokeWidth={1.75} />, disabled: busy, onSelect: () => onAction('start') },
    ...(up ? [{ id: 'stop', label: t('containers.actions.stop'), icon: <Square className={icon} strokeWidth={1.75} />, disabled: busy, onSelect: () => onAction('stop') }] : []),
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
          {t('containers.logs')}
        </Link>
        <Menu label={t('containers.menu', { name: c.name })} items={items} className="size-[30px] border border-line text-muted hover:text-fg">
          <Ellipsis className="size-[15px]" />
        </Menu>
      </div>
    </div>
  )
}

/** "8080→80/tcp", "53/udp": the published port first, as one reaches it. */
const portLabel = (p: ContainerPort) => `${p.public ? `${p.public}→` : ''}${p.private}${p.protocol === 'tcp' ? '' : `/${p.protocol}`}`
