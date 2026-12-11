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
    <Panel id="serveur" className="flex items-center gap-[15px] px-5 py-[17px]">
      <span className="grid size-[38px] place-items-center rounded-lg border border-line">
        <Server className="size-5" strokeWidth={1.5} />
      </span>

      <div className="w-[235px]">
        <div className="flex items-center gap-2">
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
          {server.online ? <StatusPill tone="ok" flame>En ligne</StatusPill> : <StatusPill tone="panne">Hors ligne</StatusPill>}
        </div>
        <p className="mt-[2px] text-[11px] text-muted">
          {server.os}
          {server.ip && ` · ${server.ip}`}
        </p>
      </div>

      <Fact label="Hôte" value={server.hostname} />
      <Fact label="Configuration" value={`${server.cpu_cores} vCPU / ${Math.round(toGb(server.memory_total))} Go RAM`} />
      <Fact label="Uptime" value={server.latest ? formatUptime(server.latest.uptime_secs) : '—'} />

      <button
        type="button"
        disabled
        title="Bientôt disponible"
        className="ml-auto flex items-center gap-2 rounded-md border border-line px-3 py-[7px] font-medium disabled:cursor-not-allowed"
      >
        <SquareTerminal className="size-4" strokeWidth={1.5} />
        Terminal
      </button>
    </Panel>
  )
}

function Fact({ label, value }: { label: string; value: string }) {
  return (
    <div className="w-[242px]">
      <p className="text-[11px] uppercase text-muted">{label}</p>
      <p className="mt-[2px]">{value}</p>
    </div>
  )
}
