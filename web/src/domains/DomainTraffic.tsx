import { Link } from '@tanstack/react-router'
import { useState } from 'react'
import { Trans, useTranslation } from 'react-i18next'
import { useDomainHistory, useDomainTop } from '../api/domains'
import type { CheckPoint, DomainSummary, MetricRange, TopEntry, TrafficPoint, TrafficTop, Uptime } from '../api/types'
import { useApiError } from '../lib/apiError'
import { RANGE_MS, type Slot, toSlots } from '../lib/buckets'
import { useFormat } from '../lib/format'
import { TONE_HEX } from '../lib/tones'

const RANGES: MetricRange[] = ['1h', '6h', '24h', '7d']
/** Slots of each period: one per minute over an hour, the minute being what the proxy counts. */
const BUCKETS: Record<MetricRange, number> = { '1h': 60, '6h': 72, '24h': 72, '7d': 84 }
/** The hub checks a domain every 10 minutes: its checks are never split finer (`check_buckets`). */
const CHECK_EVERY_MS = 600_000
const checkBuckets = (range: MetricRange) => Math.max(1, Math.min(BUCKETS[range], RANGE_MS[range] / CHECK_EVERY_MS))

const STATUS = [
  { label: '2xx', color: TONE_HEX.ok, of: (p: TrafficPoint) => p.status_2xx },
  { label: '3xx', color: TONE_HEX.veille, of: (p: TrafficPoint) => p.status_3xx },
  { label: '4xx', color: TONE_HEX.surveiller, of: (p: TrafficPoint) => p.status_4xx },
  { label: '5xx', color: TONE_HEX.panne, of: (p: TrafficPoint) => p.status_5xx },
]
const MEDIAN = '#ff7a33'
const P95 = '#8a3d22'
const RECEIVED = TONE_HEX.veille
const SENT = '#c9bcd3'
const EMPTY = '#3b3341'

type Format = ReturnType<typeof useFormat>

/** A domain's traffic and availability over a period: requests by status, response time, bandwidth and checks; its top paths and clients from the access log. */
export function DomainTraffic({ domain, serverId }: { domain: DomainSummary; serverId: string }) {
  const { t } = useTranslation()
  const format = useFormat()
  const errorText = useApiError()
  const [range, setRange] = useState<MetricRange>('24h')
  const { data, error } = useDomainHistory(domain.id, range, BUCKETS[range])
  const counting = data?.counting
  const label = (ts: number) => format.clock(new Date(ts).toISOString(), range === '7d')
  const note =
    counting === 'not_proxied'
      ? t('domainTraffic.notProxied')
      : counting === 'agent_outdated'
        ? t('domainTraffic.agentOutdated')
        : counting === 'stopped' && data?.stopped_since
          ? t('domainTraffic.stopped', { date: format.dateTime(data.stopped_since) })
          : null

  return (
    <section aria-label={t('domainTraffic.title')} className="flex flex-col gap-4 rounded-md border border-line px-4 py-3">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h3 className="text-[12.5px] font-medium">{t('domainTraffic.title')}</h3>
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
      {!data ? (
        <p className={error ? 'text-panne' : 'text-muted'}>{error ? errorText(error) : t('common.loading')}</p>
      ) : (
        <>
          {note && <p className={`text-[11.5px] ${counting === 'stopped' ? 'text-surveiller' : 'text-muted'}`}>{note}</p>}
          <Totals traffic={data.traffic} uptime={data.uptime} format={format} />
          <div className="grid gap-x-6 gap-y-4 sm:grid-cols-2">
            <TrafficCharts points={data.traffic} until={data.traffic_until} range={range} label={label} />
            <ChecksChart points={data.checks} range={range} label={label} />
          </div>
          {(counting === 'counting' || counting === 'stopped') && <TopLists domain={domain} serverId={serverId} />}
        </>
      )}
    </section>
  )
}

const sum = (values: number[]) => values.reduce((a, b) => a + b, 0)

/** The period's totals, and the uptime over the last day, week and month. */
function Totals({ traffic, uptime, format }: { traffic: TrafficPoint[]; uptime: Uptime; format: Format }) {
  const { t } = useTranslation()
  const requests = sum(traffic.map((p) => p.requests))
  const errors = sum(traffic.map((p) => p.status_5xx))
  const timed = traffic.filter((p) => p.latency_p95_ms !== null)
  const timedRequests = sum(timed.map((p) => p.requests))
  const p95 = timedRequests > 0 ? sum(timed.map((p) => (p.latency_p95_ms ?? 0) * p.requests)) / timedRequests : null
  const bytes = sum(traffic.map((p) => p.bytes_in + p.bytes_out))
  const share = (value: number | null) => (value === null ? '–' : format.percent(value, 1))
  const facts = [
    { label: t('domainTraffic.requests'), value: format.compact(requests) },
    { label: t('domainTraffic.serverErrors'), value: share(requests > 0 ? (errors / requests) * 100 : null) },
    { label: t('domainTraffic.p95'), value: p95 === null ? '–' : format.ms(p95) },
    { label: t('domainTraffic.bandwidth'), value: format.bytes(bytes) },
    { label: t('domainTraffic.uptimeDay'), value: share(uptime.day) },
    { label: t('domainTraffic.uptimeWeek'), value: share(uptime.week) },
    { label: t('domainTraffic.uptimeMonth'), value: share(uptime.month) },
  ]
  return (
    <dl className="grid grid-cols-2 gap-x-6 gap-y-3 sm:grid-cols-4">
      {facts.map((f) => (
        <div key={f.label} className="flex min-w-0 flex-col gap-[2px]">
          <dt className="text-[11px] text-muted">{f.label}</dt>
          <dd className="font-mono text-[13px]">{f.value}</dd>
        </div>
      ))}
    </dl>
  )
}

/** One bar of a chart: its parts stacked from the bottom, or nothing in that slot. */
interface Bar {
  ts: number
  parts: number[] | null
  colors: string[]
  title: string
}

/** A chart of stacked bars over the period, its first and last times below. */
function Chart({ title, legend, bars, label, empty }: { title: string; legend: { label: string; color: string }[]; bars: Bar[]; label: (ts: number) => string; empty: string | null }) {
  const max = Math.max(...bars.map((b) => (b.parts ? sum(b.parts) : 0)), 1e-9)
  return (
    <figure className="flex min-w-0 flex-col gap-2">
      <figcaption className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px]">
        <span className="font-medium text-fg">{title}</span>
        {legend.map((l) => (
          <span key={l.label} className="flex items-center gap-[5px] text-muted">
            <span className="size-[6px] rounded-full" style={{ background: l.color }} aria-hidden="true" />
            {l.label}
          </span>
        ))}
      </figcaption>
      <div className="relative flex h-[64px] items-end gap-px">
        {bars.map((b) =>
          b.parts && sum(b.parts) > 0 ? (
            <span key={b.ts} title={b.title} className="flex flex-1 flex-col-reverse overflow-hidden rounded-t-[1px]" style={{ height: `${Math.max(4, (sum(b.parts) / max) * 100)}%` }}>
              {b.parts.map((part, i) => part > 0 && <span key={i} className="min-h-px" style={{ flexGrow: part, background: b.colors[i] }} />)}
            </span>
          ) : (
            <span key={b.ts} title={b.title} className="h-[4%] flex-1 rounded-t-[1px]" style={{ background: `${EMPTY}b3` }} />
          ),
        )}
        {empty && <p className="absolute inset-0 grid place-items-center text-[11.5px] text-muted">{empty}</p>}
      </div>
      {bars.length > 0 && (
        <div className="flex justify-between text-[10.5px] text-muted">
          <span>{label(bars[0].ts)}</span>
          <span>{label(bars[bars.length - 1].ts)}</span>
        </div>
      )}
    </figure>
  )
}

/** Requests by status class, response time and bandwidth, slot by slot. */
function TrafficCharts({ points, until, range, label }: { points: TrafficPoint[]; until: string; range: MetricRange; label: (ts: number) => string }) {
  const { t } = useTranslation()
  const format = useFormat()
  const slots = toSlots(points, range, BUCKETS[range], until)
  const empty = points.length === 0 ? t('domainTraffic.noTraffic') : null
  const bars = (parts: (p: TrafficPoint) => number[], colors: string[], detail: (p: TrafficPoint) => string) =>
    slots.map(({ ts, point }: Slot<TrafficPoint>) => ({
      ts,
      parts: point ? parts(point) : null,
      colors,
      title: `${label(ts)} · ${point ? detail(point) : t('chart.noData')}`,
    }))
  const median = t('domainTraffic.median')
  const p95 = t('domainTraffic.p95th')
  const received = t('domainTraffic.received')
  const sent = t('domainTraffic.sent')
  return (
    <>
      <Chart
        title={t('domainTraffic.requests')}
        legend={STATUS}
        bars={bars(
          (p) => STATUS.map((s) => s.of(p)),
          STATUS.map((s) => s.color),
          (p) => STATUS.map((s) => `${s.label} ${format.compact(s.of(p))}`).join(' · '),
        )}
        label={label}
        empty={empty}
      />
      <Chart
        title={t('domainTraffic.responseTime')}
        legend={[
          { label: median, color: MEDIAN },
          { label: p95, color: P95 },
        ]}
        bars={bars(
          (p) => (p.latency_p50_ms === null || p.latency_p95_ms === null ? [0] : [p.latency_p50_ms, Math.max(0, p.latency_p95_ms - p.latency_p50_ms)]),
          [MEDIAN, P95],
          (p) => (p.latency_p50_ms === null || p.latency_p95_ms === null ? t('chart.noData') : `${median} ${format.ms(p.latency_p50_ms)} · ${p95} ${format.ms(p.latency_p95_ms)}`),
        )}
        label={label}
        empty={empty}
      />
      <Chart
        title={t('domainTraffic.bandwidth')}
        legend={[
          { label: received, color: RECEIVED },
          { label: sent, color: SENT },
        ]}
        bars={bars(
          (p) => [p.bytes_in, p.bytes_out],
          [RECEIVED, SENT],
          (p) => `${received} ${format.bytes(p.bytes_in)} · ${sent} ${format.bytes(p.bytes_out)}`,
        )}
        label={label}
        empty={empty}
      />
    </>
  )
}

/** The response time of the hub's checks, slot by slot; a slot with a check that found the domain down is red. */
function ChecksChart({ points, range, label }: { points: CheckPoint[]; range: MetricRange; label: (ts: number) => string }) {
  const { t } = useTranslation()
  const format = useFormat()
  const slots = toSlots(points, range, checkBuckets(range))
  const up = t('domainTraffic.up')
  const down = t('domainStatus.down')
  const max = Math.max(...points.map((p) => p.latency_ms ?? 0), 1)
  const bars: Bar[] = slots.map(({ ts, point }) => {
    if (!point) return { ts, parts: null, colors: [], title: `${label(ts)} · ${t('chart.noData')}` }
    const time = point.latency_ms === null ? null : format.ms(point.latency_ms)
    const title = [label(ts), time, point.down > 0 ? t('domainTraffic.downChecks', { count: point.down }) : null].filter(Boolean).join(' · ')
    // A slot with a check down shows whole, in red.
    if (point.down > 0) return { ts, parts: [max], colors: [TONE_HEX.panne], title }
    return { ts, parts: [point.latency_ms ?? 0], colors: [TONE_HEX.ok], title }
  })
  return (
    <Chart
      title={t('domainTraffic.checks')}
      legend={[
        { label: up, color: TONE_HEX.ok },
        { label: down, color: TONE_HEX.panne },
      ]}
      bars={bars}
      label={label}
      empty={points.length === 0 ? t('domainTraffic.noChecks') : null}
    />
  )
}

/** The paths and clients that asked most, from the access log; how to turn it on while it is off. */
function TopLists({ domain, serverId }: { domain: DomainSummary; serverId: string }) {
  const { t } = useTranslation()
  const format = useFormat()
  const errorText = useApiError()
  const { data, error, isPending } = useDomainTop(domain.id, true)
  if (isPending) return <p className="text-[11.5px] text-muted">{t('common.loading')}</p>
  if (error) return <p className="text-[11.5px] text-panne">{errorText(error)}</p>
  if (!data.access_log || !data.top) {
    return (
      <p className="text-[11.5px] text-muted">
        <Trans
          i18nKey="domainTraffic.accessLogOff"
          components={{ a: <Link to="/serveurs/$serverId" params={{ serverId }} className="underline decoration-dotted underline-offset-2 hover:text-braise" /> }}
        />
      </p>
    )
  }
  const top: TrafficTop = data.top
  if (top.requests === 0) return <p className="text-[11.5px] text-muted">{t('domainTraffic.topEmpty')}</p>
  return (
    <div className="flex flex-col gap-2">
      <div className="grid gap-x-6 gap-y-3 sm:grid-cols-2">
        <TopList title={t('domainTraffic.topPaths')} entries={top.paths} format={format} />
        <TopList title={t('domainTraffic.topClients')} entries={top.clients} format={format} />
      </div>
      {top.since && <p className="text-[11px] text-muted">{t('domainTraffic.topFrom', { count: top.requests, date: format.dateTime(top.since) })}</p>}
    </div>
  )
}

function TopList({ title, entries, format }: { title: string; entries: TopEntry[]; format: Format }) {
  const most = Math.max(...entries.map((e) => e.requests), 1)
  return (
    <div className="flex min-w-0 flex-col gap-1">
      <h4 className="text-[11px] font-medium">{title}</h4>
      <ol className="flex flex-col gap-[2px]">
        {entries.map((e) => (
          <li key={e.value} className="relative flex items-center justify-between gap-3 px-2 py-[2px] text-[11.5px]">
            <span className="absolute inset-y-0 left-0 rounded-sm bg-line/60" style={{ width: `${(e.requests / most) * 100}%` }} aria-hidden="true" />
            <span className="relative min-w-0 truncate font-mono" title={e.value}>
              {e.value}
            </span>
            <span className="relative shrink-0 font-mono text-muted">{format.compact(e.requests)}</span>
          </li>
        ))}
      </ol>
    </div>
  )
}
