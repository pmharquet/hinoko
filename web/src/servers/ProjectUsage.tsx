import { Link } from '@tanstack/react-router'
import { Info } from 'lucide-react'
import { useState, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { useServerUsage } from '../api/usage'
import type { MetricRange, ServerSummary, UsageGroup, UsageGroupKind, UsagePoint } from '../api/types'
import { Empty } from '../components/ListSection'
import { Panel } from '../components/Panel'
import { Choice, Legend, StackedArea, type Series } from '../components/StackedArea'
import { useApiError } from '../lib/apiError'
import { toSlots } from '../lib/buckets'
import { percent, useFormat } from '../lib/format'
import { groupColors } from '../lib/projectColors'
import { USAGE_BUCKETS, USAGE_RANGES, axisMax } from '../lib/usage'
import { useNow } from '../lib/useNow'

type Measure = 'cpu' | 'memory'
const MEASURES: Measure[] = ['cpu', 'memory']
const AXIS = [1, 0.75, 0.5, 0.25, 0]

/** A group's name and colour, and its place in the answer. */
interface Named {
  key: string
  name: string
  color: string
  group: UsageGroup
}

/** What each project uses on the server: over time, now, and on disk. */
export function ProjectUsage({ server }: { server: ServerSummary }) {
  const { t } = useTranslation()
  const errorText = useApiError()
  const [range, setRange] = useState<MetricRange>('24h')
  const { data, error } = useServerUsage(server.id, range, USAGE_BUCKETS[range])

  const groups = data?.groups ?? []
  // Given once for every chart, so a project has the same colour in each.
  const colors = groupColors(groups.map((group) => group.group))
  const named: Named[] = groups.map((group, i) => ({
    key: keyOf(group.group),
    name: group.group.kind === 'project' ? group.group.name : t(`usage.${group.group.kind}`),
    color: colors[i],
    group,
  }))
  const nothing = data && data.points.length === 0 && !data.current_at && !data.disk_checked_at

  return (
    <section className="flex flex-col gap-4">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div className="min-w-0">
          <h2 className="text-[14px] font-medium">{t('usage.title')}</h2>
          <p className="mt-1 text-[12px] text-muted">{t('usage.hint')}</p>
        </div>
        <Choice label={t('chart.period')} options={USAGE_RANGES} value={range} onChange={setRange} text={(r) => t(`chart.ranges.${r}`)} />
      </div>
      {!data ? (
        <Panel>
          <Empty>{error ? errorText(error) : t('common.loading')}</Empty>
        </Panel>
      ) : nothing ? (
        <Panel>
          <Empty>{t('usage.empty')}</Empty>
        </Panel>
      ) : (
        <>
          <UsageChart server={server} range={range} until={data.until} points={data.points} named={named} />
          <div className="grid grid-cols-1 items-start gap-[14px] lg:grid-cols-2">
            <MemoryShare server={server} named={named} current={!!data.current_at} />
            <DiskShare server={server} named={named} checkedAt={data.disk_checked_at} />
          </div>
          <UsageTable server={server} named={named} current={!!data.current_at} />
        </>
      )}
    </section>
  )
}

const keyOf = (group: UsageGroupKind) => (group.kind === 'project' ? group.id : group.kind)

function UsageChart({ server, range, until, points, named }: { server: ServerSummary; range: MetricRange; until: string; points: UsagePoint[]; named: Named[] }) {
  const { t } = useTranslation()
  const format = useFormat()
  const [measure, setMeasure] = useState<Measure>('cpu')
  const buckets = USAGE_BUCKETS[range]
  const slots = toSlots(points, range, buckets, until)
  const stacks = slots.map((s) => ({ ts: s.ts, values: s.point ? s.point[measure] : null }))
  // Only the groups that used something in the period, in their order.
  const shown = named.filter((_, i) => points.some((p) => p[measure][i] > 0))
  const index = shown.map((g) => named.indexOf(g))
  const series: Series[] = shown.map(({ key, name, color }) => ({ key, name, color }))
  // CPU up to the busiest slot, so a quiet server still shows who uses it; memory up to the server's.
  const highest = Math.max(0, ...points.map((p) => p.cpu.reduce((sum, v) => sum + v, 0)))
  const max = measure === 'cpu' ? Math.min(100, axisMax(highest, 0.4)) : Math.max(server.memory_total, 1)

  return (
    <Panel className="flex flex-col gap-5 px-5 py-5">
      <Choice label={t('chart.series')} options={MEASURES} value={measure} onChange={setMeasure} text={(m) => t(`metrics.${m}`)} />
      <StackedArea
        stacks={stacks.map((s) => ({ ts: s.ts, values: s.values && index.map((i) => s.values![i]) }))}
        series={series}
        max={max}
        axis={AXIS.map((f) => (measure === 'cpu' ? format.percent(f * max, max < 4 ? 1 : 0) : format.percent(f * 100)))}
        label={(ts) => format.clock(new Date(ts).toISOString(), range === '7d')}
        reading={(v) => (measure === 'cpu' ? format.percent(v, 1) : format.bytes(v))}
        empty={points.length === 0 ? t('chart.empty') : undefined}
      />
      {series.length > 0 && <Legend series={series} />}
    </Panel>
  )
}

/** A whole split between groups, the part left free last: a bar and its figures; `notice` instead when they are not known. */
function Share({
  title,
  action,
  total,
  parts,
  free,
  figure,
  notice,
}: {
  title: string
  action?: ReactNode
  total: number
  parts: { key: string; name: string; color: string; value: number }[]
  free: number
  figure: (value: number) => string
  notice?: string
}) {
  const { t } = useTranslation()
  const format = useFormat()
  const shown = parts.filter((p) => p.value > 0).sort((a, b) => b.value - a.value)
  const width = (value: number) => `${Math.min(100, percent(value, total))}%`

  return (
    <Panel className="flex flex-col gap-4 px-5 py-4">
      <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
        <h3 className="text-[13px] font-medium">{title}</h3>
        {action}
      </div>
      {notice ? (
        <p className="text-muted">{notice}</p>
      ) : (
        <>
          <div className="flex h-3 overflow-hidden rounded-[3px] bg-line/60" aria-hidden="true">
            {shown.map((p) => (
              <span key={p.key} className="h-full" style={{ width: width(p.value), background: p.color }} />
            ))}
          </div>
          <dl className="flex flex-col gap-[6px] text-[12px]">
            {[...shown, { key: 'free', name: t('usage.free'), color: '', value: Math.max(0, free) }].map((p) => (
              <div key={p.key} className="flex items-center gap-2">
                <span className={`size-[8px] shrink-0 rounded-[2px] ${p.color ? '' : 'border border-line'}`} style={p.color ? { background: p.color } : undefined} />
                <dt className="min-w-0 flex-1 truncate text-muted">{p.name}</dt>
                <dd className="tabular shrink-0">{figure(p.value)}</dd>
                <dd className="tabular w-[52px] shrink-0 text-right text-[11px] text-muted">{format.percent(percent(p.value, total), 1)}</dd>
              </div>
            ))}
          </dl>
        </>
      )}
    </Panel>
  )
}

function MemoryShare({ server, named, current }: { server: ServerSummary; named: Named[]; current: boolean }) {
  const { t } = useTranslation()
  const format = useFormat()
  const parts = named.map(({ key, name, color, group }) => ({ key, name, color, value: group.current?.memory ?? 0 }))
  const used = parts.reduce((sum, p) => sum + p.value, 0)
  return (
    <Share
      title={t('usage.memoryNow')}
      total={server.memory_total}
      parts={parts}
      free={server.memory_total - used}
      figure={format.bytes}
      notice={current ? undefined : t('usage.noCurrent')}
    />
  )
}

function DiskShare({ server, named, checkedAt }: { server: ServerSummary; named: Named[]; checkedAt: string | null }) {
  const { t } = useTranslation()
  const format = useFormat()
  const now = useNow(30_000)
  const parts = named.map(({ key, name, color, group }) => ({ key, name, color, value: group.disk?.total ?? 0 }))
  const used = server.latest?.disk_used ?? parts.reduce((sum, p) => sum + p.value, 0)
  const checked = checkedAt && <span className="text-[11px] text-muted">{t('serverSecurity.checkedAgo', { ago: format.ago(checkedAt, now) })}</span>
  return (
    <Share
      title={t('usage.diskNow')}
      action={checked}
      total={server.disk_total}
      parts={parts}
      free={server.disk_total - used}
      figure={format.bytes}
      notice={checkedAt ? undefined : t('usage.noDisk')}
    />
  )
}

type Column = 'name' | 'cpu' | 'memory' | 'network' | 'io' | 'disk'
const COLUMNS: Column[] = ['name', 'cpu', 'memory', 'network', 'io', 'disk']

/** A row's figure for a column; none when not measured. */
function figure(group: UsageGroup, column: Exclude<Column, 'name'>): number | null {
  const now = group.current
  switch (column) {
    case 'cpu':
      return now?.cpu ?? null
    case 'memory':
      return now?.memory ?? null
    case 'network':
      return now ? now.net_rx + now.net_tx : null
    case 'io':
      return now?.block_read != null && now.block_write != null ? now.block_read + now.block_write : null
    case 'disk':
      return group.disk?.total ?? null
  }
}

/** Each group's use now and its disk, sorted by the column chosen. */
function UsageTable({ server, named, current }: { server: ServerSummary; named: Named[]; current: boolean }) {
  const { t } = useTranslation()
  const format = useFormat()
  const [sort, setSort] = useState<{ column: Column; descending: boolean }>({ column: 'cpu', descending: true })

  const rows = [...named].sort((a, b) => {
    if (sort.column === 'name') return sort.descending ? b.name.localeCompare(a.name) : a.name.localeCompare(b.name)
    const [x, y] = [figure(a.group, sort.column), figure(b.group, sort.column)]
    // Not measured: last either way.
    if (x === null || y === null) return x === y ? 0 : x === null ? 1 : -1
    return sort.descending ? y - x : x - y
  })
  const choose = (column: Column) =>
    setSort((s) => (s.column === column ? { column, descending: !s.descending } : { column, descending: column !== 'name' }))
  const heading: Record<Column, string> = {
    name: t('usage.group'),
    cpu: t('metrics.cpu'),
    memory: t('metrics.memory'),
    network: t('metrics.network'),
    io: t('usage.diskIo'),
    disk: t('resources.disk'),
  }
  const none = <span className="text-muted">—</span>

  return (
    <Panel>
      <div className="overflow-x-auto">
        <table className="w-full min-w-[640px] text-left text-[12px]">
          <thead className="text-[11px] text-muted">
            <tr className="border-b border-line">
              {COLUMNS.map((column) => (
                <th
                  key={column}
                  scope="col"
                  aria-sort={sort.column === column ? (sort.descending ? 'descending' : 'ascending') : 'none'}
                  className={`px-5 py-3 font-normal ${column === 'name' ? '' : 'text-right'}`}
                >
                  <button type="button" onClick={() => choose(column)} className={`hover:text-fg ${sort.column === column ? 'text-fg' : ''}`}>
                    {heading[column]}
                    {sort.column === column && <span aria-hidden="true">{sort.descending ? ' ↓' : ' ↑'}</span>}
                  </button>
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {rows.map(({ key, name, color, group }) => {
              const now = group.current
              const disk = group.disk
              return (
                <tr key={key} className="border-t border-line first:border-t-0">
                  <td className="max-w-[240px] px-5 py-[9px]">
                    <span className="flex min-w-0 items-center gap-2">
                      <span className="size-[8px] shrink-0 rounded-[2px]" style={{ background: color }} />
                      {group.group.kind === 'project' ? (
                        <Link to="/projets/$projectId" params={{ projectId: group.group.id }} className="truncate hover:text-braise">
                          {name}
                        </Link>
                      ) : (
                        <span className="truncate text-muted">{name}</span>
                      )}
                    </span>
                  </td>
                  <td className="tabular px-5 py-[9px] text-right">{now ? format.percent(now.cpu, 1) : none}</td>
                  <td className="tabular px-5 py-[9px] text-right whitespace-nowrap">
                    {now ? (
                      <>
                        {format.bytes(now.memory)} <span className="text-[11px] text-muted">{format.percent(percent(now.memory, server.memory_total), 1)}</span>
                      </>
                    ) : (
                      none
                    )}
                  </td>
                  <td className="tabular px-5 py-[9px] text-right whitespace-nowrap">
                    {now ? (
                      <span className="inline-flex items-center gap-1" title={t('metrics.netDetail', { rx: format.mbPerSec(now.net_rx), tx: format.mbPerSec(now.net_tx) })}>
                        {format.mbPerSec(now.net_rx + now.net_tx)}
                        {now.shared_network.length > 0 && <SharedNetwork containers={now.shared_network} />}
                      </span>
                    ) : (
                      none
                    )}
                  </td>
                  <td className="tabular px-5 py-[9px] text-right whitespace-nowrap">
                    {now?.block_read != null && now.block_write != null ? (
                      <span title={t('usage.ioDetail', { read: format.mbPerSec(now.block_read), write: format.mbPerSec(now.block_write) })}>
                        {format.mbPerSec(now.block_read + now.block_write)}
                      </span>
                    ) : (
                      none
                    )}
                  </td>
                  <td className="tabular px-5 py-[9px] text-right whitespace-nowrap">
                    {disk ? (
                      <span
                        title={
                          disk.images !== null && disk.volumes !== null
                            ? t('usage.diskDetail', {
                                folder: disk.folder !== null ? format.bytes(disk.folder) : t('usage.notMeasured'),
                                images: format.bytes(disk.images),
                                volumes: format.bytes(disk.volumes),
                              })
                            : undefined
                        }
                      >
                        {format.bytes(disk.total)}
                      </span>
                    ) : (
                      none
                    )}
                  </td>
                </tr>
              )
            })}
          </tbody>
        </table>
      </div>
      {!current && <p className="border-t border-line px-5 py-[10px] text-muted">{t('usage.noCurrent')}</p>}
    </Panel>
  )
}

/** Marks a traffic that leaves out the containers without a network of their own. */
export function SharedNetwork({ containers }: { containers: string[] }) {
  const { t } = useTranslation()
  const format = useFormat()
  const text = t('usage.sharedNetwork', { containers: format.list(containers), count: containers.length })
  return (
    <span title={text} className="inline-flex text-muted">
      <Info aria-hidden="true" className="size-[12px]" />
      <span className="sr-only">{text}</span>
    </span>
  )
}
