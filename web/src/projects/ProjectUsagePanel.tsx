import { Info } from 'lucide-react'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useProjectUsage } from '../api/usage'
import type { MetricRange, ProjectSummary, ServerSummary } from '../api/types'
import { Empty } from '../components/ListSection'
import { Panel } from '../components/Panel'
import { Choice, Legend, StackedArea, type Series } from '../components/StackedArea'
import { useApiError } from '../lib/apiError'
import { toSlots } from '../lib/buckets'
import { useFormat } from '../lib/format'
import { colorsOf } from '../lib/projectColors'
import { USAGE_BUCKETS, USAGE_RANGES, axisMax } from '../lib/usage'

type Measure = 'cpu' | 'memory' | 'net'
const MEASURES: Measure[] = ['cpu', 'memory', 'net']
const AXIS = [1, 0.75, 0.5, 0.25, 0]

/** What each container of the project used over a period: its CPU, memory and network. */
export function ProjectUsagePanel({ project, server }: { project: ProjectSummary; server: ServerSummary | undefined }) {
  const { t } = useTranslation()
  const format = useFormat()
  const errorText = useApiError()
  const [range, setRange] = useState<MetricRange>('24h')
  const [measure, setMeasure] = useState<Measure>('cpu')
  const buckets = USAGE_BUCKETS[range]
  const { data, error } = useProjectUsage(project.id, range, buckets)

  const points = data?.points ?? []
  const containers = data?.containers ?? []
  const colors = colorsOf(containers)
  const series: Series[] = containers.map((name, i) => ({ key: name, name, color: colors[i] }))
  const slots = toSlots(points, range, buckets, data?.until)
  const stacks = slots.map((s) => ({ ts: s.ts, values: s.point ? s.point[measure] : null }))
  const highest = Math.max(0, ...points.map((p) => p[measure].reduce((sum, v) => sum + v, 0)))
  // CPU in shares of the server, up to all of it; memory up to the server's.
  const max =
    measure === 'cpu' ? Math.min(100, axisMax(highest, 0.4)) : measure === 'memory' && server ? Math.min(server.memory_total, axisMax(highest, 1)) : axisMax(highest, 1)
  const reading = (v: number) => (measure === 'cpu' ? format.percent(v, 1) : measure === 'memory' ? format.bytes(v) : format.mbPerSec(v))
  const shared = data?.shared_network ?? []

  return (
    <section className="flex flex-col gap-4">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div className="min-w-0">
          <h2 className="text-[14px] font-medium">{t('chart.title')}</h2>
          <p className="mt-1 text-[12px] text-muted">{t('usage.projectHint')}</p>
        </div>
        <Choice label={t('chart.period')} options={USAGE_RANGES} value={range} onChange={setRange} text={(r) => t(`chart.ranges.${r}`)} />
      </div>
      <Panel className="flex flex-col gap-5 px-5 py-5">
        {!data ? (
          <Empty>{error ? errorText(error) : t('common.loading')}</Empty>
        ) : (
          <>
            <Choice label={t('chart.series')} options={MEASURES} value={measure} onChange={setMeasure} text={(m) => t(m === 'net' ? 'metrics.network' : `metrics.${m}`)} />
            <StackedArea
              stacks={stacks}
              series={series}
              max={max}
              axis={AXIS.map((f) => (measure === 'cpu' ? format.percent(f * max, max < 4 ? 1 : 0) : reading(f * max)))}
              label={(ts) => format.clock(new Date(ts).toISOString(), range === '7d')}
              reading={reading}
              empty={points.length === 0 ? t('usage.empty') : series.length === 0 ? t('usage.noContainers') : undefined}
            />
            {series.length > 0 && <Legend series={series} />}
            {measure === 'net' && shared.length > 0 && (
              <p className="flex items-center gap-2 text-[11px] text-muted">
                <Info aria-hidden="true" className="size-[12px] shrink-0" />
                {t('usage.sharedNetwork', { containers: format.list(shared), count: shared.length })}
              </p>
            )}
          </>
        )}
      </Panel>
    </section>
  )
}
