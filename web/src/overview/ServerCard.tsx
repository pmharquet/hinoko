import type { ReactNode } from 'react'
import { Link } from '@tanstack/react-router'
import { Server, SquareTerminal } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { useLiveMetrics } from '../api/hub'
import { useTerminalEnabled } from '../api/terminal'
import { pointsToFix, SECURITY_ANCHOR, useServerSecurity } from '../api/serverSecurity'
import type { ServerSummary } from '../api/types'
import { Dropdown } from '../components/Dropdown'
import { Panel } from '../components/Panel'
import { PixelFlame } from '../components/PixelFlame'
import { StatusPill } from '../components/StatusPill'
import { TunnelState } from '../components/VpnBadge'
import { TONE_HEX, type Tone } from '../lib/tones'
import { useFormat } from '../lib/format'
import { openTerminal } from '../terminal/openTerminal'

export function ServerCard({
  server,
  servers,
  onSelect,
  heading = false,
}: {
  server: ServerSummary
  servers: ServerSummary[]
  onSelect: (id: string) => void
  /** The server's page: the name is the page's h1 (the overview has its own). */
  heading?: boolean
}) {
  const { t } = useTranslation()
  const format = useFormat()
  useLiveMetrics(server.id)
  const terminal = useTerminalEnabled()
  const name =
    servers.length > 1 ? (
      <Dropdown
        label={t('server.selected')}
        value={server.id}
        onChange={onSelect}
        options={servers.map((s) => ({
          value: s.id,
          label: s.name,
          icon: <PixelFlame color={TONE_HEX[s.online ? 'ok' : 'panne']} />,
        }))}
        className="font-medium"
        iconInTrigger={false}
      />
    ) : (
      <span className="min-w-0 truncate font-medium" title={server.name}>
        {server.name}
      </span>
    )
  return (
    <Panel
      id="serveur"
      className="grid grid-cols-[auto_minmax(0,1fr)_auto] items-center gap-x-[15px] gap-y-4 px-5 py-[17px] xl:grid-cols-[auto_minmax(0,max-content)_minmax(0,1fr)_auto]"
    >
      <span className="grid size-[38px] place-items-center rounded-lg border border-line">
        <Server className="size-5" strokeWidth={1.5} />
      </span>

      {/* From `xl` the name column is as wide as its content (up to 320px), so no
          empty space adds up before the evenly spaced facts. */}
      <div className="min-w-0 xl:max-w-[320px]">
        {/* One row whatever the name's length: the name truncates, the pill stays. */}
        <div className="flex min-w-0 items-center gap-2">
          {heading ? <h1 className="contents">{name}</h1> : name}
          {server.online ? (
            <StatusPill tone="ok" flame>
              {t('status.online')}
            </StatusPill>
          ) : (
            <StatusPill tone="panne" flame>
              {t('status.offlineServer')}
            </StatusPill>
          )}
        </div>
        <p className="mt-[2px] truncate text-[11px] text-muted">
          {server.os}
          {server.ip && ` · ${server.ip}`}
        </p>
      </div>

      {/* Below `xl` the facts drop to a second row under the name. */}
      {/* Phones: an aligned 2-column grid. Wider: one row, each fact as wide as its
          content and the space between them equal (also with VPN mode's fourth fact).
          From `xl` the row sits between the name and the Terminal button: the same
          space also goes on both ends, so the last fact does not touch the button. */}
      <div className="col-span-3 row-start-2 grid grid-cols-2 gap-4 sm:flex sm:justify-between sm:gap-6 xl:col-span-1 xl:col-start-3 xl:row-start-1 xl:justify-evenly xl:gap-[15px]">
        <Fact label={t('server.host')} value={server.hostname} />
        <Fact label={t('server.config')} value={t('server.configValue', { cores: server.cpu_cores, memory: format.gigabytes(server.memory_total) })} />
        <Fact label={t('server.uptime')} value={server.latest ? format.uptime(server.latest.uptime_secs) : '—'} />
        {server.tunnel_up !== undefined && <Fact label={t('server.vpn')} value={<TunnelState up={server.tunnel_up} />} />}
        <Fact label={t('serverSecurity.summary.label')} value={<SecuritySummary serverId={server.id} />} />
      </div>

      {terminal &&
        (server.terminal ? (
          <button
            type="button"
            disabled={!server.online}
            onClick={() => openTerminal(server.id)}
            title={server.online ? undefined : t('terminal.offline', { name: server.name })}
            aria-label={t(server.online ? 'terminal.open' : 'terminal.offline', { name: server.name })}
            className="col-start-3 row-start-1 flex items-center gap-2 rounded-md border border-line px-3 py-[7px] font-medium transition-colors enabled:hover:bg-[#23252c] disabled:cursor-not-allowed disabled:opacity-50 xl:col-start-4"
          >
            <SquareTerminal className="size-4" strokeWidth={1.5} />
            <span className="hidden sm:inline">{t('server.terminal')}</span>
          </button>
        ) : (
          <span
            title={t('terminal.disabledOnServer', { name: server.name })}
            className="col-start-3 row-start-1 flex items-center gap-2 rounded-md border border-line px-3 py-[7px] text-muted xl:col-start-4"
          >
            <SquareTerminal className="size-4" strokeWidth={1.5} />
            <span className="hidden sm:inline">{t('terminal.disabled')}</span>
          </span>
        ))}
    </Panel>
  )
}

/** "3 points to fix": the checks of the server's security checklist to fix or to watch, leading to the checklist. */
function SecuritySummary({ serverId }: { serverId: string }) {
  const { t } = useTranslation()
  const { data: security } = useServerSecurity(serverId)
  if (!security) return '—'
  const { failed, warnings } = pointsToFix(security.checks)
  const checked = security.checks.some((c) => c.status !== 'not_checked')
  const [tone, label]: [Tone, string] =
    failed + warnings > 0
      ? [failed > 0 ? 'panne' : 'surveiller', t('serverSecurity.summary.toFix', { count: failed + warnings })]
      : checked
        ? ['ok', t('serverSecurity.summary.nothing')]
        : ['veille', t('serverSecurity.status.not_checked')]
  return (
    <Link
      to="/serveurs/$serverId"
      params={{ serverId }}
      hash={SECURITY_ANCHOR}
      // Already on the server's page: the checklist is below.
      onClick={() => document.getElementById(SECURITY_ANCHOR)?.scrollIntoView({ block: 'start' })}
      className="hover:underline"
    >
      <StatusPill tone={tone} flame bare>
        {label}
      </StatusPill>
    </Link>
  )
}

function Fact({ label, value }: { label: string; value: ReactNode }) {
  return (
    <div className="min-w-0">
      <p className="text-[11px] uppercase text-muted">{label}</p>
      <p className="mt-[2px] truncate">{value}</p>
    </div>
  )
}
