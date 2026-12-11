import { ChevronDown, Server, SquareTerminal } from 'lucide-react'
import type { ServerSummary } from '../api/types'
import { Panel } from '../components/Panel'
import { StatusPill } from '../components/StatusPill'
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
      className="grid grid-cols-[auto_minmax(0,1fr)_auto] items-center gap-x-[15px] gap-y-4 px-5 py-[17px] xl:grid-cols-[auto_minmax(220px,1fr)_minmax(0,3fr)_auto]"
    >
      <span className="grid size-[38px] place-items-center rounded-lg border border-line">
        <Server className="size-5" strokeWidth={1.5} />
      </span>

      <div className="min-w-0">
        <div className="flex flex-wrap items-center gap-2">
          {servers.length > 1 ? (
            <label className="relative flex items-center font-medium">
              <span className="sr-only">Serveur affiché</span>
              <select
                value={server.id}
                onChange={(e) => onSelect(e.target.value)}
                className="appearance-none bg-transparent pr-5 font-medium outline-none"
              >
                {servers.map((s) => (
                  <option key={s.id} value={s.id} className="bg-panel">
                    {s.name}
                  </option>
                ))}
              </select>
              <ChevronDown className="pointer-events-none absolute right-0 size-3 text-muted" />
            </label>
          ) : (
            <span className="font-medium">{server.name}</span>
          )}
          {server.online ? <StatusPill tone="ok" flame>En ligne</StatusPill> : <StatusPill tone="panne" flame>Hors ligne</StatusPill>}
        </div>
        <p className="mt-[2px] text-[11px] text-muted">
          {server.os}
          {server.ip && ` · ${server.ip}`}
        </p>
      </div>

      {/* Below `xl` the facts drop to a second row under the name. */}
      <div className="col-span-3 row-start-2 grid grid-cols-2 gap-4 sm:grid-cols-3 xl:col-span-1 xl:col-start-3 xl:row-start-1">
        <Fact label="Hôte" value={server.hostname} />
        <Fact label="Configuration" value={`${server.cpu_cores} vCPU / ${Math.round(toGb(server.memory_total))} Go RAM`} />
        <Fact label="Uptime" value={server.latest ? formatUptime(server.latest.uptime_secs) : '—'} />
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

function Fact({ label, value }: { label: string; value: string }) {
  return (
    <div className="min-w-0">
      <p className="text-[11px] uppercase text-muted">{label}</p>
      <p className="mt-[2px] truncate">{value}</p>
    </div>
  )
}
