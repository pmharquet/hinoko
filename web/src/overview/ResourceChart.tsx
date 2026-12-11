import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useMetrics } from '../api/hub'
import type { MetricPoint, MetricRange, ServerSummary } from '../api/types'
import { Panel } from '../components/Panel'
import { toSlots } from '../lib/buckets'
import { percent, useFormat } from '../lib/format'

const RANGES: MetricRange[] = ['1h', '6h', '24h', '7d']

type Series = 'cpu' | 'memory' | 'network'

const SERIES: { key: Series; color: string }[] = [
  { key: 'cpu', color: '#ff7a33' },
  { key: 'memory', color: '#ffd15c' },
  { key: 'network', color: '#c9bcd3' },
]

const AXIS = [100, 75, 50, 25, 0]

const BUCKETS = 72
const TICKS = 7

export function ResourceChart({ server }: { server: ServerSummary }) {
  const { t } = useTranslation()
  const format = useFormat()
  const [range, setRange] = useState<MetricRange>('24h')
  const [series, setSeries] = useState<Series>('cpu')
  const { data: points = [] } = useMetrics(server, range, BUCKETS)

  const netMax = Math.max(...points.map((p) => p.net), 1)
  const value = (p: MetricPoint) =>
    series === 'cpu' ? p.cpu : series === 'memory' ? percent(p.mem_used, server.memory_total) : (p.net / netMax) * 100
  const color = SERIES.find((s) => s.key === series)!.color
  // The whole period is always drawn; slots without data show as stubs.
  const slots = toSlots(points, range, BUCKETS)
  const highlightFrom = slots.length - Math.round(slots.length / 6)
  const label = (ts: number) => format.clock(new Date(ts).toISOString(), range === '7d')
  const ticks = Array.from({ length: TICKS }, (_, i) => slots[Math.round((i * (slots.length - 1)) / (TICKS - 1))].ts)

  return (
    <Panel className="flex flex-col gap-5 px-5 py-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 className="text-[14px] font-medium">{t('chart.title')}</h2>
        <div role="group" aria-label={t('chart.period')} className="flex rounded-md border border-line p-[3px]">
          {RANGES.map((r) => (
            <button
              key={r}
              type="button"
              aria-pressed={range === r}
              onClick={() => setRange(r)}
              className={`rounded px-2 py-[3px] text-[11px] ${range === r ? 'bg-line font-medium text-fg' : 'text-muted hover:text-fg'}`}
            >
              {t(`chart.ranges.${r}`)}
            </button>
          ))}
        </div>
      </div>

      <div role="group" aria-label={t('chart.series')} className="flex gap-5">
        {SERIES.map((s) => (
          <button
            key={s.key}
            type="button"
            aria-pressed={series === s.key}
            onClick={() => setSeries(s.key)}
            className={`flex items-center gap-2 text-[11px] ${series === s.key ? 'text-fg' : 'text-muted hover:text-fg'}`}
          >
            <span className="size-[6px] rounded-full" style={{ background: s.color }} />
            {t(`metrics.${s.key}`)}
          </button>
        ))}
      </div>

      <div className="flex gap-4">
        <div className="flex h-[130px] flex-col justify-between text-[11px] text-muted">
          {AXIS.map((v) => (
            <span key={v} className="leading-none">{format.percent(v)}</span>
          ))}
        </div>
        <div className="flex flex-1 flex-col gap-4">
          <div className="relative flex h-[130px] items-end gap-px sm:gap-[3px]">
            {slots.map((slot, i) =>
              slot.point ? (
                <span
                  key={slot.ts}
                  title={`${label(slot.ts)} · ${format.percent(value(slot.point), 1)}`}
                  className="flex-1 rounded-t-[1px]"
                  style={{
                    height: `${Math.max(3, value(slot.point))}%`,
                    background: i >= highlightFrom ? color : '#3b3341',
                  }}
                />
              ) : (
                <span key={slot.ts} title={`${label(slot.ts)} · ${t('chart.noData')}`} className="h-[4%] flex-1 rounded-t-[1px] bg-[#3b3341]/70" />
              ),
            )}
            {points.length === 0 && (
              <p className="absolute inset-0 grid place-items-center text-muted">{t('chart.empty')}</p>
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
