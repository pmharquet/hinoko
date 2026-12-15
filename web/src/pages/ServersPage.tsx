import { Link } from '@tanstack/react-router'
import { KeyRound, Server, Trash2 } from 'lucide-react'
import { type ReactNode, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useLiveMetrics, useServers } from '../api/hub'
import { useProjects } from '../api/projects'
import { usePendingServers } from '../api/servers'
import type { PendingServer, ServerSummary } from '../api/types'
import { HubError } from '../components/HubError'
import { Panel } from '../components/Panel'
import { Rise } from '../components/Rise'
import { StatusPill } from '../components/StatusPill'
import { percent, useFormat } from '../lib/format'
import { BUTTON_BASE, SECONDARY } from '../lib/styles'
import { useNow } from '../lib/useNow'
import { NoServers } from '../overview/NoServers'
import { AddServerButton, AddServerDialog } from '../servers/AddServerDialog'
import { CancelPendingDialog, RotateTokenDialog } from '../servers/ServerDialogs'

export function ServersPage() {
  const { t } = useTranslation()
  const { data: servers, isError, isFetching, refetch } = useServers()
  const { data: projects = [] } = useProjects()
  const { data: pending = [] } = usePendingServers()
  const [adding, setAdding] = useState(false)
  const now = useNow(30_000)

  if (isError && !servers) return <HubError onRetry={() => void refetch()} retrying={isFetching} />
  if (!servers) return <p className="px-4 py-10 text-muted sm:px-6 lg:px-9">{t('common.loading')}</p>

  return (
    <div className="flex flex-col gap-6 px-4 pt-7 pb-10 sm:px-6 lg:px-9 lg:pt-9">
      <Rise index={0} className="flex items-center gap-3">
        <h1 className="text-[26px] leading-[1.3] font-semibold">{t('nav.servers')}</h1>
        {servers.length > 0 && <span className="text-muted">{servers.length}</span>}
        <span className="flex-1" />
        {(servers.length > 0 || pending.length > 0) && <AddServerButton onClick={() => setAdding(true)} />}
      </Rise>
      <Rise index={1} className="flex flex-col gap-3">
        {pending.map((p) => (
          <PendingRow key={p.name} server={p} now={now} />
        ))}
        {servers.length === 0 && pending.length === 0 ? (
          <NoServers />
        ) : (
          servers.map((s) => <ServerRow key={s.id} server={s} projects={projects.filter((p) => p.server_id === s.id).length} now={now} />)
        )}
      </Rise>
      {adding && <AddServerDialog onClose={() => setAdding(false)} />}
    </div>
  )
}

/** A server whose token is issued and whose agent never connected. */
function PendingRow({ server, now }: { server: PendingServer; now: number }) {
  const { t } = useTranslation()
  const format = useFormat()
  const [action, setAction] = useState<'rotate' | 'cancel' | null>(null)
  return (
    <Panel className="flex flex-wrap items-center gap-x-6 gap-y-3 border-dashed px-5 py-4">
      <div className="flex min-w-[220px] flex-1 items-center gap-3">
        <span className="grid size-[38px] shrink-0 place-items-center rounded-lg border border-dashed border-line text-muted">
          <Server className="size-5" strokeWidth={1.5} />
        </span>
        <div className="min-w-0 flex-1">
          <div className="flex min-w-0 items-center gap-2">
            <span className="min-w-0 truncate font-medium">{server.name}</span>
            <StatusPill tone="veille" flame bare>
              {t('servers.pending')}
            </StatusPill>
          </div>
          <p className="mt-[2px] truncate text-[11px] text-muted">{t('servers.pendingHint', { ago: format.ago(server.created_at, now) })}</p>
        </div>
      </div>
      <div className="flex gap-2">
        <button type="button" className={`${SECONDARY} flex items-center gap-2`} onClick={() => setAction('rotate')}>
          <KeyRound className="size-[13px]" strokeWidth={1.75} />
          {t('servers.rotate')}
        </button>
        <button
          type="button"
          className={`${BUTTON_BASE} grid place-items-center px-2`}
          aria-label={t('servers.cancelPending', { name: server.name })}
          title={t('servers.cancelPending', { name: server.name })}
          onClick={() => setAction('cancel')}
        >
          <Trash2 className="size-[13px]" strokeWidth={1.75} />
        </button>
      </div>
      {action === 'rotate' && <RotateTokenDialog pending={server.name} onClose={() => setAction(null)} />}
      {action === 'cancel' && <CancelPendingDialog name={server.name} onClose={() => setAction(null)} />}
    </Panel>
  )
}

function ServerRow({ server, projects, now }: { server: ServerSummary; projects: number; now: number }) {
  const { t } = useTranslation()
  const format = useFormat()
  useLiveMetrics(server.id)
  const s = server.online ? server.latest : null
  return (
    <Link to="/serveurs/$serverId" params={{ serverId: server.id }} className="group block rounded-lg outline-none focus-visible:ring-2 focus-visible:ring-braise/60">
      <Panel className="grid grid-cols-2 gap-x-6 gap-y-4 px-5 py-4 transition-colors duration-300 group-hover:border-[#3a3340] sm:grid-cols-5 xl:grid-cols-[minmax(0,1.7fr)_repeat(5,minmax(0,1fr))] xl:items-center">
        <div className="col-span-2 flex min-w-0 items-center gap-3 sm:col-span-5 xl:col-span-1">
          <span className="grid size-[38px] shrink-0 place-items-center rounded-lg border border-line">
            <Server className="size-5" strokeWidth={1.5} />
          </span>
          <div className="min-w-0 flex-1">
            <div className="flex min-w-0 items-center gap-2">
              <span className="min-w-0 truncate font-medium">{server.name}</span>
              {server.online ? (
                <StatusPill tone="ok" flame bare>
                  {t('status.online')}
                </StatusPill>
              ) : (
                <StatusPill tone="panne" flame bare>
                  {t('status.offlineServer')}
                </StatusPill>
              )}
            </div>
            <p className="mt-[2px] truncate text-[11px] text-muted">
              {server.online ? [server.os, server.ip].filter(Boolean).join(' · ') : t('servers.lastSeen', { ago: format.ago(server.last_seen, now) })}
            </p>
          </div>
        </div>
        <Gauge label={t('metrics.cpu')} value={s ? s.cpu : null} />
        <Gauge label={t('metrics.memory')} value={s ? percent(s.mem_used, server.memory_total) : null} />
        <Gauge label={t('metrics.storage')} value={s ? percent(s.disk_used, server.disk_total) : null} />
        <Fact label={t('server.uptime')}>{s ? format.uptime(s.uptime_secs) : '—'}</Fact>
        <Fact label={t('nav.projects')}>{projects}</Fact>
      </Panel>
    </Link>
  )
}

/** A usage percentage with a thin bar, coloured by how close to full it is. */
function Gauge({ label, value }: { label: string; value: number | null }) {
  const format = useFormat()
  const color = value === null ? '' : value >= 90 ? 'bg-panne' : value >= 75 ? 'bg-surveiller' : 'bg-ok'
  return (
    <Fact label={label}>
      <span className="tabular">{value === null ? '—' : format.percent(value)}</span>
      <span aria-hidden="true" className="mt-[6px] block h-[3px] overflow-hidden rounded-full bg-line">
        {value !== null && <span className={`block h-full rounded-full ${color}`} style={{ width: `${Math.min(100, Math.max(2, value))}%` }} />}
      </span>
    </Fact>
  )
}

function Fact({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="min-w-0">
      <p className="text-[11px] text-muted uppercase">{label}</p>
      <div className="mt-[2px] truncate">{children}</div>
    </div>
  )
}
