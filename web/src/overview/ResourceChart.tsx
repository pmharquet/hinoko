import { useState } from 'react'
import { useMetrics } from '../api/hub'
import type { MetricPoint, MetricRange, ServerSummary } from '../api/types'
import { Panel } from '../components/Panel'
import { toSlots } from '../lib/buckets'
import { formatClock, percent } from '../lib/format'

const RANGES: { value: MetricRange; label: string }[] = [
  { value: '1h', label: '1 h' },
  { value: '6h', label: '6 h' },
  { value: '24h', label: '24 h' },
  { value: '7d', label: '7 j' },
]

type Series = 'cpu' | 'mem' | 'net'

const SERIES: { key: Series; label: string; color: string }[] = [
  { key: 'cpu', label: 'CPU', color: '#ff7a33' },
  { key: 'mem', label: 'Mémoire', color: '#ffd15c' },
  { key: 'net', label: 'Réseau', color: '#c9bcd3' },
]

const BUCKETS = 72
const TICKS = 7

export function ResourceChart({ server, demo }: { server: ServerSummary; demo: boolean }) {
  const [range, setRange] = useState<MetricRange>('24h')
  const [series, setSeries] = useState<Series>('cpu')
  const { data: points = [] } = useMetrics(server, demo, range, BUCKETS)

  const netMax = Math.max(...points.map((p) => p.net), 1)
  const value = (p: MetricPoint) =>
    series === 'cpu' ? p.cpu : series === 'mem' ? percent(p.mem_used, server.memory_total) : (p.net / netMax) * 100
  const color = SERIES.find((s) => s.key === series)!.color
  // The whole period is always drawn; slots without data show as stubs.
  const slots = toSlots(points, range, BUCKETS)
  const highlightFrom = slots.length - Math.round(slots.length / 6)
  const label = (ts: number) => formatClock(new Date(ts).toISOString(), range === '7d')
  const ticks = Array.from({ length: TICKS }, (_, i) => slots[Math.round((i * (slots.length - 1)) / (TICKS - 1))].ts)

  return (
    <Panel className="flex flex-col gap-5 px-5 py-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 className="text-[14px] font-medium">Utilisation des ressources</h2>
        <div role="group" aria-label="Période" className="flex rounded-md border border-line p-[3px]">
          {RANGES.map((r) => (
            <button
              key={r.value}
              type="button"
              aria-pressed={range === r.value}
              onClick={() => setRange(r.value)}
              className={`rounded px-2 py-[3px] text-[11px] ${range === r.value ? 'bg-line font-medium text-fg' : 'text-muted hover:text-fg'}`}
            >
              {r.label}
            </button>
          ))}
        </div>
      </div>

      <div role="group" aria-label="Série" className="flex gap-5">
        {SERIES.map((s) => (
          <button
            key={s.key}
            type="button"
            aria-pressed={series === s.key}
            onClick={() => setSeries(s.key)}
            className={`flex items-center gap-2 text-[11px] ${series === s.key ? 'text-fg' : 'text-muted hover:text-fg'}`}
          >
            <span className="size-[6px] rounded-full" style={{ background: s.color }} />
            {s.label}
          </button>
        ))}
      </div>

      <div className="flex gap-4">
        <div className="flex h-[130px] flex-col justify-between text-[11px] text-muted">
          {['100 %', '75 %', '50 %', '25 %', '0 %'].map((l) => (
            <span key={l} className="leading-none">{l}</span>
          ))}
        </div>
        <div className="flex flex-1 flex-col gap-4">
          <div className="relative flex h-[130px] items-end gap-px sm:gap-[3px]">
            {slots.map((slot, i) =>
              slot.point ? (
                <span
                  key={slot.ts}
                  title={`${label(slot.ts)} · ${value(slot.point).toFixed(1)} %`}
                  className="flex-1 rounded-t-[1px]"
                  style={{
                    height: `${Math.max(3, value(slot.point))}%`,
                    background: i >= highlightFrom ? color : '#3b3341',
                  }}
                />
              ) : (
                <span key={slot.ts} title={`${label(slot.ts)} · aucune mesure`} className="h-[4%] flex-1 rounded-t-[1px] bg-[#3b3341]/70" />
              ),
            )}
            {points.length === 0 && (
              <p className="absolute inset-0 grid place-items-center text-muted">Pas encore de mesures sur cette période.</p>
            )}
          </div>
          <div className="flex justify-between text-[11px] text-muted">
            {ticks.map((ts, i) => (
              // Every other label only on narrow screens, so they never overlap.
              <span key={ts} className={i % 2 === 1 ? 'hidden sm:inline' : undefined}>
                {label(ts)}
              </span>
            ))}
          </div>
        </div>
      </div>
    </Panel>
  )
}
