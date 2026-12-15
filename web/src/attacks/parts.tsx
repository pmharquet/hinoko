import { Link } from '@tanstack/react-router'
import type { ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import type { AttackReport, AttackServer, AttackSource, ServerSummary } from '../api/types'
import { Empty, ListSection } from '../components/ListSection'
import { Panel } from '../components/Panel'
import { useFormat } from '../lib/format'
import { SOURCE_OF, SOURCES } from './sources'

const colorOf = (source: AttackSource) => SOURCES.find((s) => s.key === source)!.color

/** A figure of the period, large, under its name. */
export function Stat({ label, value }: { label: string; value: string }) {
  return (
    <Panel className="flex flex-col gap-1 px-5 py-4">
      <span className="text-[11px] text-muted">{label}</span>
      <span className="text-[22px] leading-tight font-semibold tabular-nums">{value}</span>
    </Panel>
  )
}

/** A static tag on a network run by a hosting provider. */
export function HostingTag() {
  const { t } = useTranslation()
  return <span className="shrink-0 rounded border border-line px-[6px] py-px text-[10.5px] text-muted">{t('attacks.hosting')}</span>
}

/** A tag on an address banned now, with the end of its ban on hover. */
export function BannedTag({ until }: { until: string }) {
  const { t } = useTranslation()
  const format = useFormat()
  return (
    <span title={t('security.bans.until', { date: format.dateTime(until) })} className="shrink-0 rounded border border-panne/40 px-[6px] py-px text-[10.5px] text-panne">
      {t('attacks.banned')}
    </span>
  )
}

/** The attempts of each bar of the period, stacked by source. */
export function Timeline({ report }: { report: AttackReport }) {
  const { t } = useTranslation()
  const format = useFormat()
  const totals = report.timeline.map((b) => b.ssh + b.http + b.hub)
  const max = Math.max(1, ...totals)
  const label = (ts: string) => (report.range === '30d' ? format.date(ts) : format.clock(ts, report.range === '7d'))
  const ticks = [0, Math.floor((report.timeline.length - 1) / 2), report.timeline.length - 1]
  return (
    <Panel className="flex flex-col gap-4 px-5 py-5">
      <div className="flex flex-wrap items-center gap-x-5 gap-y-2">
        <h2 className="mr-auto text-[14px] font-medium">{t('attacks.timeline')}</h2>
        {SOURCES.map((s) => (
          <span key={s.key} className="flex items-center gap-2 text-[11px] text-muted">
            <span className="size-[6px] rounded-full" style={{ background: s.color }} />
            {t(`attacks.sources.${s.key}`)}
          </span>
        ))}
      </div>
      <div className="flex h-[120px] items-end gap-px sm:gap-[3px]">
        {report.timeline.map((bar, i) => {
          const total = totals[i]
          const title = `${label(bar.ts)} · ${t('attacks.attempts', { count: total })}`
          return total === 0 ? (
            <span key={bar.ts} title={title} className="h-[4%] flex-1 rounded-t-[1px] bg-[#3b3341]/70" />
          ) : (
            <span key={bar.ts} title={title} className="flex flex-1 flex-col-reverse overflow-hidden rounded-t-[1px]" style={{ height: `${Math.max(4, (total / max) * 100)}%` }}>
              {SOURCES.map((s) => bar[s.key] > 0 && <span key={s.key} style={{ height: `${(bar[s.key] / total) * 100}%`, background: s.color }} />)}
            </span>
          )
        })}
      </div>
      <div className="flex justify-between text-[11px] text-muted">
        {ticks.map((i) => (
          <span key={i}>{report.timeline[i] && label(report.timeline[i].ts)}</span>
        ))}
      </div>
    </Panel>
  )
}

/** The kinds of attempts, the most first, with a bar in their source's colour. */
export function Kinds({ report }: { report: AttackReport }) {
  const { t } = useTranslation()
  const format = useFormat()
  const max = Math.max(1, ...report.kinds.map((k) => k.count))
  return (
    <Panel className="flex flex-col gap-4 px-5 py-5">
      <h2 className="text-[14px] font-medium">{t('attacks.kindsTitle')}</h2>
      <ul className="flex flex-col gap-3">
        {report.kinds.map((k) => (
          <li key={k.kind} className="flex flex-col gap-1">
            <div className="flex items-baseline gap-3 text-[12px]">
              <span className="min-w-0 flex-1">{t(`attacks.kinds.${k.kind}`)}</span>
              <span className="text-muted tabular-nums">{format.integer(k.count)}</span>
            </div>
            <span className="h-[3px] rounded-full bg-line">
              <span className="block h-full rounded-full" style={{ width: `${Math.max(2, (k.count / max) * 100)}%`, background: colorOf(SOURCE_OF[k.kind]) }} />
            </span>
          </li>
        ))}
      </ul>
    </Panel>
  )
}

/** One row of a top list. */
export interface TopRow {
  key: string
  main: ReactNode
  sub?: ReactNode
  count: number
  /** Under the count. */
  aside?: ReactNode
  /** What the row's action failed with, under its text. */
  error?: ReactNode
  /** After the count: what can be done with the row. */
  action?: ReactNode
}

/** A ranked list: what was tried the most, with its attempts; `mono` for addresses, usernames and paths. */
export function TopList({ title, rows, mono = true }: { title: string; rows: TopRow[]; mono?: boolean }) {
  const { t } = useTranslation()
  const format = useFormat()
  return (
    <Panel className="flex flex-col">
      <h2 className="border-b border-line px-5 py-4 text-[14px] font-medium">{title}</h2>
      {rows.length === 0 ? (
        <Empty>{t('attacks.noneInPeriod')}</Empty>
      ) : (
        <ol className="flex flex-col divide-y divide-line">
          {rows.map((row) => (
            <li key={row.key} className="flex items-center gap-4 px-5 py-[10px]">
              <div className="flex min-w-0 flex-1 flex-col gap-[2px]">
                <span className={`truncate text-[12px] ${mono ? 'font-mono' : 'font-medium'}`}>{row.main}</span>
                {row.sub && <span className="flex min-w-0 items-center gap-2 text-[11px] text-muted">{row.sub}</span>}
                {row.error && (
                  <span role="alert" className="text-[11px] text-panne">
                    {row.error}
                  </span>
                )}
              </div>
              <div className="flex shrink-0 flex-col items-end gap-[2px]">
                <span className="text-[12px] tabular-nums">{format.integer(row.count)}</span>
                {row.aside && <span className="text-[11px] text-muted">{row.aside}</span>}
              </div>
              {row.action}
            </li>
          ))}
        </ol>
      )}
    </Panel>
  )
}

/** Where each server's attempts are read from: its SSH log and its access log. */
export function Sources({ sources, servers }: { sources: AttackServer[]; servers: ServerSummary[] }) {
  const { t } = useTranslation()
  // Connected without telling: an agent older than the attacks page.
  const unknown = (s: AttackServer) => (servers.find((v) => v.id === s.server_id)?.online ? t('attacks.sources.outdated') : t('attacks.sources.unknown'))
  const sshText = (s: AttackServer) =>
    !s.ssh ? unknown(s) : s.ssh.kind === 'journal' ? t('attacks.sources.journal') : s.ssh.kind === 'file' ? s.ssh.path : t('attacks.sources.unreadable')
  const off = sources.some((s) => !s.access_log)
  return (
    <ListSection title={t('attacks.sources.title')} hint={t('attacks.sources.hint')}>
      {sources.length === 0 ? (
        <Empty>{t('attacks.sources.none')}</Empty>
      ) : (
        <>
          <ul className="flex flex-col divide-y divide-line">
            {sources.map((s) => (
              <li key={s.server_id} className="flex flex-wrap items-center gap-x-6 gap-y-1 px-5 py-3 text-[12px]">
                <Link to="/serveurs/$serverId" params={{ serverId: s.server_id }} className="min-w-[120px] flex-1 truncate font-medium hover:text-braise">
                  {servers.find((v) => v.id === s.server_id)?.name ?? s.server_id}
                </Link>
                <span className="flex items-center gap-2">
                  <span className="text-muted">{t('attacks.sources.ssh')}</span>
                  <span className={`${s.ssh?.kind === 'file' ? 'font-mono text-[11.5px]' : ''} ${s.ssh?.kind === 'unreadable' ? 'text-attention' : ''}`}>{sshText(s)}</span>
                </span>
                <span className="flex items-center gap-2">
                  <span className="text-muted">{t('attacks.sources.http')}</span>
                  <span className={s.access_log ? '' : 'text-attention'}>{t(s.access_log ? 'attacks.sources.accessLogOn' : 'attacks.sources.accessLogOff')}</span>
                </span>
              </li>
            ))}
          </ul>
          {off && <p className="border-t border-line px-5 py-3 text-[11.5px] text-muted">{t('attacks.sources.accessLogHint')}</p>}
        </>
      )}
    </ListSection>
  )
}
