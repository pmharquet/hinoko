import { Cpu, HardDrive, Layers, Network } from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import { useMetrics } from '../api/hub'
import type { MetricPoint, ServerSummary } from '../api/types'
import { BarHistory } from '../components/BarHistory'
import { Panel } from '../components/Panel'
import { toSlots } from '../lib/buckets'
import { oneDecimal, percent, toGb, toMbPerSec } from '../lib/format'

const HISTORY_BUCKETS = 32

interface Card {
  label: string
  icon: LucideIcon
  value: string
  unit: string
  note: string
  history: (number | null)[]
  from: string
  to: string
  delta?: number
}

export function MetricCards({ server, demo }: { server: ServerSummary; demo: boolean }) {
  const { data: points = [] } = useMetrics(server, demo, '1h', HISTORY_BUCKETS)
  const s = server.latest
  const slots = toSlots(points, '1h', HISTORY_BUCKETS)
  const series = (f: (p: MetricPoint) => number) => slots.map((s) => (s.point ? f(s.point) : null))
  const cpuAvg = points.length ? points.reduce((sum, p) => sum + p.cpu, 0) / points.length : 0

  const cards: Card[] = [
    {
      label: 'CPU',
      icon: Cpu,
      value: oneDecimal(s?.cpu ?? 0),
      unit: '%',
      note: `${server.cpu_cores} cœurs disponibles`,
      history: series((p) => p.cpu),
      from: '#8a3d22',
      to: '#ff7a33',
      delta: s && points.length ? s.cpu - cpuAvg : undefined,
    },
    {
      label: 'Mémoire',
      icon: Layers,
      value: oneDecimal(toGb(s?.mem_used ?? 0)),
      unit: `/ ${Math.round(toGb(server.memory_total))} Go`,
      note: `${Math.round(percent(s?.mem_used ?? 0, server.memory_total))} % de la mémoire utilisée`,
      history: series((p) => p.mem_used),
      from: '#7d6a33',
      to: '#ffd15c',
    },
    {
      label: 'Stockage',
      icon: HardDrive,
      value: oneDecimal(toGb(s?.disk_used ?? 0)),
      unit: `/ ${Math.round(toGb(server.disk_total))} Go`,
      note: `${oneDecimal(percent(s?.disk_used ?? 0, server.disk_total))} % du disque utilisé`,
      history: series((p) => p.disk_used),
      from: '#3e4f78',
      to: '#7fb2ff',
    },
    {
      label: 'Réseau',
      icon: Network,
      value: oneDecimal(toMbPerSec((s?.net_rx ?? 0) + (s?.net_tx ?? 0))),
      unit: 'Mo/s',
      note: `${oneDecimal(toMbPerSec(s?.net_rx ?? 0))} Mo/s entrant · ${oneDecimal(toMbPerSec(s?.net_tx ?? 0))} sortant`,
      history: series((p) => p.net),
      from: '#5a5260',
      to: '#c9bcd3',
    },
  ]

  return (
    <div className="grid grid-cols-1 gap-[14px] sm:grid-cols-2 xl:grid-cols-4">
      {cards.map((c) => (
        <Panel key={c.label} className="flex flex-col gap-3 px-[18px] py-4">
          <div className="flex items-center gap-2 text-[11px] text-muted">
            <c.icon className="size-[14px]" strokeWidth={1.5} />
            <span className="flex-1">{c.label}</span>
            {c.delta !== undefined && (
              <span className={c.delta <= 0 ? 'text-ok' : 'text-attention'}>
                {c.delta <= 0 ? '−' : '+'} {oneDecimal(Math.abs(c.delta))} %
              </span>
            )}
          </div>
          <p className="flex items-baseline gap-[6px]">
            <span className="tabular text-[30px] leading-none font-medium">{c.value}</span>
            <span className="text-[11px] text-muted">{c.unit}</span>
          </p>
          <BarHistory values={c.history} from={c.from} to={c.to} />
          <p className="text-[11px] text-muted">{c.note}</p>
        </Panel>
      ))}
    </div>
  )
}
