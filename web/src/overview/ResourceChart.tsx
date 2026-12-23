import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useMetrics } from '../api/hub'
import type { MetricPoint, MetricRange, ServerSummary } from '../api/types'
import { Panel } from '../components/Panel'
import { toSlots } from '../lib/buckets'
import { percent, useFormat } from '../lib/format'

const RANGES: MetricRange[] = ['1h', '6h', '24h', '7d']

type Series = 'cpu' | 'memory' | 'network' | 'load' | 'steal' | 'iowait' | 'swap'

const SERIES: { key: Series; color: string }[] = [
  { key: 'cpu', color: '#ff7a33' },
  { key: 'memory', color: '#ffd15c' },
  { key: 'network', color: '#c9bcd3' },
  { key: 'load', color: '#ae82ff' },
  { key: 'steal', color: '#ff5a52' },
  { key: 'iowait', color: '#7fb2ff' },
  { key: 'swap', color: '#5fd98a' },
]

const AXIS = [100, 75, 50, 25, 0]

const BUCKETS = 72
const TICKS = 7

export function ResourceChart({ server }: { server: ServerSummary }) {
  const { t } = useTranslation()
  const format = useFormat()
  const [range, setRange] = useState<MetricRange>('24h')
  const [series, setSeries] = useState<Series>('cpu')
  const { data } = useMetrics(server, range, BUCKETS)
  const points = data?.points ?? []

  const netMax = Math.max(...points.map((p) => p.net), 1)
  const cores = Math.max(server.cpu_cores, 1)
  /** The bar's height, out of 100; none when the series has no figure for the point. */
  const value = (p: MetricPoint): number | null => {
    switch (series) {
      case 'cpu':
        return p.cpu
      case 'memory':
        return percent(p.mem_used, server.memory_total)
      case 'network':
        return (p.net / netMax) * 100
      case 'load':
        return p.load === null ? null : Math.min(100, (p.load / cores) * 100)
      default:
        return p[series]
    }
  }
  /** What the bar's tooltip says of it. */
  const reading = (p: MetricPoint, v: number) => (series === 'load' && p.load !== null ? t('chart.load', { load: format.oneDecimal(p.load) }) : format.percent(v, 1))
  const color = SERIES.find((s) => s.key === series)!.color
  const empty =
    points.length === 0
      ? t('chart.empty')
      : points.every((p) => value(p) === null)
        ? t(series === 'swap' && server.latest?.swap_total === 0 ? 'chart.noSwap' : 'chart.notCollected')
        : undefined
  // The whole period is always drawn; slots without data show as stubs.
  const slots = toSlots(points, range, BUCKETS, data?.until)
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

      <div role="group" aria-label={t('chart.series')} className="flex flex-wrap gap-x-5 gap-y-2">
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
            {slots.map((slot, i) => {
              const v = slot.point ? value(slot.point) : null
              return slot.point && v !== null ? (
                <span
                  key={slot.ts}
                  title={`${label(slot.ts)} · ${reading(slot.point, v)}`}
                  className="flex-1 rounded-t-[1px]"
                  style={{
                    height: `${Math.max(3, v)}%`,
                    background: i >= highlightFrom ? color : '#3b3341',
                  }}
                />
              ) : (
                <span key={slot.ts} title={`${label(slot.ts)} · ${t('chart.noData')}`} className="h-[4%] flex-1 rounded-t-[1px] bg-[#3b3341]/70" />
              )
            })}
            {empty && <p className="absolute inset-0 grid place-items-center px-4 text-center text-muted">{empty}</p>}
          </div>
          <div className="flex justify-between text-[11px] text-muted">
            {ticks.map((ts, i) => (
              // Every other label only on narrow screens, so they never overlap.
              <span key={ts} className={i % 2 === 1 ? 'hidden sm:inline' : undefined}>
                {label(ts)}
              </span>
            ))}
          </div>
          {series === 'load' && <p className="text-[11px] text-muted">{t('chart.loadScale')}</p>}
        </div>
      </div>
    </Panel>
  )
}
