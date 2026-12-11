import type { ReactNode } from 'react'
import { Server, SquareTerminal } from 'lucide-react'
import type { ServerSummary } from '../api/types'
import { Dropdown } from '../components/Dropdown'
import { Panel } from '../components/Panel'
import { PixelFlame } from '../components/PixelFlame'
import { StatusPill } from '../components/StatusPill'
import { TunnelState } from '../components/VpnBadge'
import { TONE_HEX } from '../lib/tones'
import { formatUptime, toGb } from '../lib/format'

export function ServerCard({
  server,
  servers,
  onSelect,
}: {
  server: ServerSummary
  servers: ServerSummary[]
  onSelect: (id: string) => void
}) {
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
          {servers.length > 1 ? (
            <Dropdown
              label="Serveur affiché"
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
          )}
          {server.online ? <StatusPill tone="ok" flame>En ligne</StatusPill> : <StatusPill tone="panne" flame>Hors ligne</StatusPill>}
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
        <Fact label="Hôte" value={server.hostname} />
        <Fact label="Configuration" value={`${server.cpu_cores} vCPU / ${Math.round(toGb(server.memory_total))} Go RAM`} />
        <Fact label="Uptime" value={server.latest ? formatUptime(server.latest.uptime_secs) : '—'} />
        {server.tunnel_up !== undefined && <Fact label="VPN" value={<TunnelState up={server.tunnel_up} />} />}
      </div>

      <button
        type="button"
        disabled
        title="Bientôt disponible"
        aria-label="Terminal (bientôt disponible)"
        className="col-start-3 row-start-1 flex items-center gap-2 rounded-md border border-line px-3 py-[7px] font-medium disabled:cursor-not-allowed xl:col-start-4"
      >
        <SquareTerminal className="size-4" strokeWidth={1.5} />
        <span className="hidden sm:inline">Terminal</span>
      </button>
    </Panel>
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
