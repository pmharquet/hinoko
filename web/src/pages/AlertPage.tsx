import { Link } from '@tanstack/react-router'
import type { TFunction } from 'i18next'
import type { ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { ActivityRow } from '../activity/ActivityRow'
import { Analyses, Block } from '../ai/Analyses'
import { ALERT_KINDS, INVESTIGATED, contextAnchor, oomVictim } from '../alerts/kinds'
import { HttpError } from '../api/auth'
import { alertDetailKey, useAlertDetail } from '../api/ai'
import type { Alert, ContextContainer, IncidentContext } from '../api/types'
import { HubError } from '../components/HubError'
import { Panel } from '../components/Panel'
import { useFormat } from '../lib/format'
import { useNow } from '../lib/useNow'

/** A line or row evidence may point at, highlighted when it does. */
const ITEM = 'scroll-mt-20 rounded-sm target:bg-braise/15'
const LOG = 'flex flex-col overflow-x-auto rounded-md border border-line bg-bg px-3 py-2 font-mono text-[11.5px] leading-[1.5]'
const CELL = 'px-2 py-1 text-right font-mono first:text-left'
/** What could not be read, by the label of its part. */
const GAP = { containers: 'containers.title', logs: 'nav.logs', commits: 'project.commits' } as const

/** An alert, open or resolved: what it is about, its analyses, and what was kept when it opened. */
export function AlertPage({ id }: { id: string }) {
  const { t } = useTranslation()
  const format = useFormat()
  const now = useNow(30_000)
  const { data, error, isFetching, refetch } = useAlertDetail(id)

  if (!data) {
    const missing = error instanceof HttpError && error.status === 404
    if (error && !missing) return <HubError onRetry={() => void refetch()} retrying={isFetching} />
    return <p className="px-9 pt-9 text-muted">{t(missing ? 'shell.notFound' : 'common.loading')}</p>
  }
  const { alert, context, analyses, applied } = data
  const detail = ALERT_KINDS[alert.kind].detail?.(alert, t, format, now)
  return (
    <div className="flex max-w-[1100px] flex-col gap-6 px-4 pt-7 pb-10 sm:px-6 lg:px-9 lg:pt-9">
      <header className="flex flex-col gap-1">
        <p className="text-[12px] text-muted">{t(`alerts.severity.${alert.severity}`)}</p>
        <h1 className="text-[26px] leading-[1.3] font-semibold">{t(`alerts.kinds.${alert.kind}`)}</h1>
        <p className="flex flex-wrap gap-x-2 text-muted">
          <Subject alert={alert} />
          {detail && <span>· {detail}</span>}
        </p>
        <p className="text-[12px] text-muted">
          {format.dateTime(alert.opened_at)}
          {alert.resolved_at && ` – ${format.dateTime(alert.resolved_at)}`}
        </p>
      </header>
      {INVESTIGATED.has(alert.kind) && (
        <Analyses
          path={`/api/alerts/${id}`}
          queryKey={alertDetailKey(id)}
          analyses={analyses}
          projectId={alert.project_id}
          linked
          scope={{ resolved: !!alert.resolved_at, applied }}
        />
      )}
      {context && <Context context={context} now={now} />}
    </div>
  )
}

/** "server / project · domain", each a link to its page. */
function Subject({ alert }: { alert: Alert }) {
  const link = 'hover:text-braise'
  return (
    <>
      {alert.server_id && (
        <Link to="/serveurs/$serverId" params={{ serverId: alert.server_id }} className={link}>
          {alert.server}
        </Link>
      )}
      {alert.project_id && (
        <Link to="/projets/$projectId" params={{ projectId: alert.project_id }} className={link}>
          / {alert.project}
        </Link>
      )}
      {alert.domain && <span>· {alert.domain}</span>}
    </>
  )
}

function containerState(c: ContextContainer, t: TFunction) {
  const state = c.exit_code ? t('containers.status.failed', { code: c.exit_code }) : t(`containers.status.${c.health === 'unhealthy' ? 'unhealthy' : c.state}`)
  return c.restart_count ? `${state} · ${t('containers.restarts', { count: c.restart_count })}` : state
}

/** What was kept: each item has the anchor evidence links to. */
function Context({ context: c, now }: { context: IncidentContext; now: number }) {
  const { t } = useTranslation()
  const format = useFormat()
  const time = (iso: string) => format.clock(iso, true)
  const percent = (n: number | null) => (n == null ? '—' : format.percent(n))
  const d = c.deployment
  return (
    <Panel className="flex flex-col gap-5 px-5 py-5">
      <h2 className="font-medium">
        {t('analysis.context')} <span className="text-[12px] font-normal text-muted">{format.dateTime(c.captured_at)}</span>
      </h2>
      {d && (
        <Block title={t('deploy.title')}>
          <p className="text-[12px] text-muted">
            {[d.commit && `${d.commit.slice(0, 7)}`, d.exit_code != null && t('containers.status.failed', { code: d.exit_code })].filter(Boolean).join(' · ')}
          </p>
          <div className={LOG}>
            {d.log.map((line, i) => (
              <span key={i} id={contextAnchor('deployment', 0, d.log_from + i)} className={`${ITEM} whitespace-pre-wrap`}>
                {line}
              </span>
            ))}
          </div>
        </Block>
      )}
      {!!c.commits.length && (
        <Block title={c.commits_since_success ? t('analysis.commitsSince') : t('project.commits')}>
          <ul className="flex flex-col gap-1">
            {c.commits.map((commit, i) => (
              <li key={commit.sha} id={contextAnchor('commit', i)} className={ITEM}>
                <code className="font-mono text-[11.5px] text-muted">{commit.sha.slice(0, 7)}</code> {commit.summary}{' '}
                <span className="text-muted">· {commit.author}</span>
              </li>
            ))}
          </ul>
        </Block>
      )}
      {!!c.containers.length && (
        <Block title={t('containers.title')}>
          <ul className="flex flex-col gap-1">
            {c.containers.map((container, i) => (
              <li key={container.name} id={contextAnchor('container', i)} className={ITEM}>
                <span className="font-mono text-[12px]">{container.name}</span>{' '}
                <span className="text-muted">
                  {container.image} · {containerState(container, t)}
                </span>
              </li>
            ))}
          </ul>
        </Block>
      )}
      {c.logs.map((log, i) => (
        <Block key={log.container} title={`${t('nav.logs')} · ${log.container}`}>
          <div className={LOG}>
            {log.lines.map((line, n) => (
              <span key={n} id={contextAnchor('log', i, n)} className={`${ITEM} whitespace-pre-wrap ${line.source === 'stderr' ? 'text-attention' : ''}`}>
                {line.ts && <span className="text-muted">{format.logTime(line.ts)} </span>}
                {line.text}
              </span>
            ))}
          </div>
        </Block>
      ))}
      {!!c.metrics.length && (
        <Block title={t('analysis.metrics')}>
          <Table
            head={['', t('metrics.cpu'), t('metrics.memory'), t('metrics.storage'), t('metrics.swap'), t('metrics.load'), t('metrics.iowait')]}
            rows={c.metrics.map((m, i) => [
              contextAnchor('metric', i),
              [time(m.at), percent(m.cpu), percent(m.memory), percent(m.disk), percent(m.swap), m.load1?.toFixed(2) ?? '—', percent(m.iowait)],
            ])}
          />
        </Block>
      )}
      {!!c.traffic.length && (
        <Block title={t('domainTraffic.title')}>
          <Table
            head={['', t('domainTraffic.requests'), '4xx', '5xx', t('domainTraffic.p95')]}
            rows={c.traffic.map((m, i) => [
              contextAnchor('traffic', i),
              [time(m.minute), format.integer(m.requests), format.integer(m.status_4xx), format.integer(m.status_5xx), m.latency_p95_ms == null ? '—' : format.ms(m.latency_p95_ms)],
            ])}
          />
        </Block>
      )}
      {!!c.checks.length && (
        <Block title={t('domainTraffic.checks')}>
          <Table
            head={['', '', t('domainTraffic.responseTime')]}
            rows={c.checks.map((check, i) => [
              contextAnchor('check', i),
              [time(check.at), t(`domainStatus.${check.status}`), check.latency_ms == null ? '—' : format.ms(check.latency_ms)],
            ])}
          />
        </Block>
      )}
      {!!c.oom_kills.length && (
        <Block title={t('alerts.kinds.oom_kill')}>
          <ul className="flex flex-col gap-1">
            {c.oom_kills.map((kill, i) => (
              <li key={i} id={contextAnchor('oom_kill', i)} className={ITEM}>
                <span className="text-muted">{time(kill.at)}</span> {oomVictim({ process: kill.process ?? undefined, container: kill.container ?? undefined }, t)}
              </li>
            ))}
          </ul>
        </Block>
      )}
      {!!c.events.length && (
        <Block title={t('nav.activity')}>
          <ol className="flex flex-col gap-3">
            {c.events.map((entry, i) => (
              <ActivityRow key={entry.id} id={contextAnchor('event', i)} entry={entry} now={now} />
            ))}
          </ol>
        </Block>
      )}
      {!!c.gaps.length && (
        <ul className="flex flex-col gap-1 text-[12px] text-muted">
          {c.gaps.map((gap) => (
            <li key={gap}>{gap === 'server_offline' ? t('deploy.error.server_offline') : `${t(GAP[gap])} · ${t('attacks.sources.unreadable')}`}</li>
          ))}
        </ul>
      )}
    </Panel>
  )
}

function Table({ head, rows }: { head: string[]; rows: [string, ReactNode[]][] }) {
  return (
    <div className="overflow-x-auto">
      <table className="text-[12px]">
        <thead className="text-muted">
          <tr>
            {head.map((h, i) => (
              <th key={i} className={`${CELL} font-normal`}>
                {h}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map(([anchor, cells]) => (
            <tr key={anchor} id={anchor} className={ITEM}>
              {cells.map((cell, i) => (
                <td key={i} className={CELL}>
                  {cell}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}
