import type { ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { useServerResources } from '../api/serverResources'
import type { DiskForecast, DiskReport, DockerDiskUsage, OomKill, ServerSummary } from '../api/types'
import { Empty, ListSection } from '../components/ListSection'
import { useApiError } from '../lib/apiError'
import { percent, useFormat } from '../lib/format'
import { useNow } from '../lib/useNow'

const DOCKER_KINDS: (keyof DockerDiskUsage)[] = ['images', 'containers', 'volumes', 'build_cache']

/** Days in a year: a disk full later than that is not worth a count of days. */
const YEAR = 365
/** Under this many days left, the forecast is a warning. */
const SOON = 7

/** What the charts don't show: when the disk fills up and what takes it, and the out-of-memory kills. */
export function ServerResources({ server }: { server: ServerSummary }) {
  const { data, error } = useServerResources(server.id)
  const errorText = useApiError()
  const { t } = useTranslation()
  const status = !data ? <Empty>{error ? errorText(error) : t('common.loading')}</Empty> : null

  return (
    <div className="grid grid-cols-1 items-start gap-[14px] lg:grid-cols-2">
      <DiskPanel disk={data?.disk ?? null} forecast={data?.forecast} status={status} />
      <OomPanel kills={data?.oom_kills} status={status} />
    </div>
  )
}

function DiskPanel({ disk, forecast, status }: { disk: DiskReport | null; forecast?: DiskForecast; status: ReactNode }) {
  const { t } = useTranslation()
  const format = useFormat()
  const now = useNow(30_000)
  const checked = disk && <span className="text-[11px] text-muted">{t('serverSecurity.checkedAgo', { ago: format.ago(disk.checked_at, now) })}</span>

  return (
    <ListSection title={t('resources.disk')} hint={t('resources.diskHint')} action={checked}>
      {status ?? (
        <>
          <dl className="flex flex-col divide-y divide-line">
            <Row label={t('resources.forecast')}>{forecast && <Forecast forecast={forecast} now={now} />}</Row>
            {disk && (
              <Row label={t('resources.inodes')}>
                {disk.inodes_used !== null && disk.inodes_total !== null ? (
                  t('resources.inodesUsed', {
                    percent: format.percent(percent(disk.inodes_used, disk.inodes_total), 1),
                    used: format.compact(disk.inodes_used),
                    total: format.compact(disk.inodes_total),
                  })
                ) : (
                  <span className="text-muted">{t('resources.noInodes')}</span>
                )}
              </Row>
            )}
            {disk?.docker &&
              DOCKER_KINDS.map((kind) => {
                const share = disk.docker![kind]
                return (
                  <Row
                    key={kind}
                    label={
                      <>
                        {t(`resources.docker.${kind}`)} <span className="tabular text-[11px]">{share.count}</span>
                      </>
                    }
                  >
                    <span className="tabular">{format.bytes(share.size)}</span>
                    {share.reclaimable > 0 && <span className="text-[11px] text-muted">{t('resources.reclaimable', { size: format.bytes(share.reclaimable) })}</span>}
                  </Row>
                )
              })}
          </dl>
          {(!disk || !disk.docker) && (
            <p className="border-t border-line px-5 py-[10px] text-muted">{t(disk ? 'errors.no_docker' : 'resources.noReport')}</p>
          )}
        </>
      )}
    </ListSection>
  )
}

/** A line of the disk panel: what, then its figures. */
function Row({ label, children }: { label: ReactNode; children: ReactNode }) {
  return (
    <div className="flex flex-wrap items-baseline gap-x-4 gap-y-1 px-5 py-[10px]">
      <dt className="min-w-[110px] text-muted">{label}</dt>
      <dd className="flex min-w-0 flex-1 flex-wrap items-baseline justify-end gap-x-3 gap-y-1 text-right">{children}</dd>
    </div>
  )
}

function Forecast({ forecast, now }: { forecast: DiskForecast; now: number }) {
  const { t } = useTranslation()
  const format = useFormat()
  switch (forecast.kind) {
    case 'too_early':
      return <span className="text-muted">{t('resources.tooEarly')}</span>
    case 'steady':
      return <span>{t('resources.steady')}</span>
    case 'filling': {
      const days = Math.max(1, Math.round((Date.parse(forecast.full_at) - now) / 86_400_000))
      return (
        <>
          <span className={days < SOON ? 'text-attention' : undefined} title={format.dateTime(forecast.full_at)}>
            {days > YEAR ? t('resources.fullLater') : t('resources.fullIn', { count: days })}
          </span>
          <span className="text-[11px] text-muted">{t('resources.growth', { size: format.bytes(forecast.per_day) })}</span>
        </>
      )
    }
  }
}

function OomPanel({ kills, status }: { kills?: OomKill[]; status: ReactNode }) {
  const { t } = useTranslation()
  const format = useFormat()
  const now = useNow(30_000)

  return (
    <ListSection title={t('resources.oomKills')} hint={t('resources.oomHint')}>
      {status ??
        (!kills?.length ? (
          <Empty>{t('resources.noOomKills')}</Empty>
        ) : (
          <ul className="flex flex-col divide-y divide-line">
            {kills.map((kill, i) => (
              <li key={`${kill.at}-${i}`} className="flex items-baseline gap-3 px-5 py-[10px]">
                <span className={`min-w-0 truncate ${kill.process ? 'font-mono text-[12px]' : 'text-muted'}`}>{kill.process ?? t('resources.unknownProcess')}</span>
                {kill.container && <span className="min-w-0 truncate text-[12px] text-muted">{kill.container}</span>}
                <span className="flex-1" />
                <time dateTime={kill.at} title={format.dateTime(kill.at)} className="shrink-0 text-[11px] whitespace-nowrap text-muted">
                  {format.ago(kill.at, now)}
                </time>
              </li>
            ))}
          </ul>
        ))}
    </ListSection>
  )
}
