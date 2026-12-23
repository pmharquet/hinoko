import { Cpu, HardDrive, Layers, Network } from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { useLiveMetrics, useMetrics } from '../api/hub'
import type { MetricPoint, ServerSummary } from '../api/types'
import { BarHistory } from '../components/BarHistory'
import { Panel } from '../components/Panel'
import { toSlots } from '../lib/buckets'
import { percent, toGb, toMbPerSec, useFormat } from '../lib/format'

const HISTORY_BUCKETS = 32

interface Card {
  id: string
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

export function MetricCards({ server }: { server: ServerSummary }) {
  const { t } = useTranslation()
  const format = useFormat()
  const { data } = useMetrics(server, '1h', HISTORY_BUCKETS)
  const points = data?.points ?? []
  useLiveMetrics(server.id)
  const s = server.latest
  const slots = toSlots(points, '1h', HISTORY_BUCKETS, data?.until)
  const series = (f: (p: MetricPoint) => number) => slots.map((s) => (s.point ? f(s.point) : null))
  const cpuAvg = points.length ? points.reduce((sum, p) => sum + p.cpu, 0) / points.length : 0

  const cards: Card[] = [
    {
      id: 'cpu',
      label: t('metrics.cpu'),
      icon: Cpu,
      value: format.oneDecimal(s?.cpu ?? 0),
      unit: '%',
      note: t('metrics.cores', { count: server.cpu_cores }),
      history: series((p) => p.cpu),
      from: '#8a3d22',
      to: '#ff7a33',
      delta: s && points.length ? s.cpu - cpuAvg : undefined,
    },
    {
      id: 'memory',
      label: t('metrics.memory'),
      icon: Layers,
      value: format.oneDecimal(toGb(s?.mem_used ?? 0)),
      unit: t('metrics.ofTotal', { total: format.gigabytes(server.memory_total) }),
      note: t('metrics.memoryUsed', { percent: format.percent(percent(s?.mem_used ?? 0, server.memory_total)) }),
      history: series((p) => p.mem_used),
      from: '#7d6a33',
      to: '#ffd15c',
    },
    {
      id: 'storage',
      label: t('metrics.storage'),
      icon: HardDrive,
      value: format.oneDecimal(toGb(s?.disk_used ?? 0)),
      unit: t('metrics.ofTotal', { total: format.gigabytes(server.disk_total) }),
      note: t('metrics.diskUsed', { percent: format.percent(percent(s?.disk_used ?? 0, server.disk_total), 1) }),
      history: series((p) => p.disk_used),
      from: '#3e4f78',
      to: '#7fb2ff',
    },
    {
      id: 'network',
      label: t('metrics.network'),
      icon: Network,
      value: format.oneDecimal(toMbPerSec((s?.net_rx ?? 0) + (s?.net_tx ?? 0))),
      unit: format.mbPerSecUnit,
      note: t('metrics.netDetail', { rx: format.mbPerSec(s?.net_rx ?? 0), tx: format.mbPerSec(s?.net_tx ?? 0) }),
      history: series((p) => p.net),
      from: '#5a5260',
      to: '#c9bcd3',
    },
  ]

  return (
    <div className="grid grid-cols-1 gap-[14px] sm:grid-cols-2 xl:grid-cols-4">
      {cards.map((c) => (
        <Panel key={c.id} className="flex flex-col gap-3 px-[18px] py-4">
          <div className="flex items-center gap-2 text-[11px] text-muted">
            <c.icon className="size-[14px]" strokeWidth={1.5} />
            <span className="flex-1">{c.label}</span>
            {c.delta !== undefined && (
              <span className={c.delta <= 0 ? 'text-ok' : 'text-attention'}>
                {format.percent(c.delta, 1, true)}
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
