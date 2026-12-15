import { useNavigate } from '@tanstack/react-router'
import { lazy, Suspense, useState } from 'react'
import { Trans, useTranslation } from 'react-i18next'
import { useAttacks } from '../api/attacks'
import { useBans, useLiftBan } from '../api/bans'
import { useServers } from '../api/hub'
import type { AttackPlace, AttackRange, AttackReport, Ban } from '../api/types'
import { BannedTag, HostingTag, Kinds, Sources, Stat, Timeline, TopList } from '../attacks/parts'
import { SOURCE_OF } from '../attacks/sources'
import { BanDialog } from '../bans/BansSection'
import { DocsLink } from '../components/DocsLink'
import { Dropdown } from '../components/Dropdown'
import { HubError } from '../components/HubError'
import { Panel } from '../components/Panel'
import { PixelFlame } from '../components/PixelFlame'
import { Rise } from '../components/Rise'
import { useApiError } from '../lib/apiError'
import { useFormat } from '../lib/format'
import { CHIP } from '../lib/styles'
import { TONE_HEX } from '../lib/tones'
import { useNow } from '../lib/useNow'

/** The map and its land outline: only fetched when this page draws it. */
const WorldMap = lazy(() => import('../attacks/WorldMap'))

const RANGES: AttackRange[] = ['24h', '7d', '30d']

/** Who tries to get into the servers and the hub, and from where: on every server, or on `server`. */
export function AttacksPage({ server }: { server?: string }) {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const [range, setRange] = useState<AttackRange>('24h')
  const { data: servers = [] } = useServers()
  const { data: report, isError, isFetching, refetch } = useAttacks(range, server)

  if (isError && !report) return <HubError onRetry={() => void refetch()} retrying={isFetching} />

  return (
    <div className="flex flex-col gap-6 px-4 pt-7 pb-10 sm:px-6 lg:px-9 lg:pt-9">
      <Rise index={0} className="flex flex-wrap items-center gap-3">
        <div className="mr-auto flex min-w-0 flex-col gap-1">
          <h1 className="text-[26px] leading-[1.3] font-semibold">{t('nav.attacks')}</h1>
          <p className="text-[12px] text-muted">
            {t('attacks.hint')} <DocsLink section="attacks" />
          </p>
        </div>
        {servers.length > 0 && (
          <Dropdown
            value={server ?? ''}
            onChange={(id) => void navigate({ to: '/attaques', search: id ? { server: id } : {}, replace: true })}
            label={t('common.server')}
            options={[
              { value: '', label: t('projects.allServers') },
              ...servers.map((s) => ({ value: s.id, label: s.name, icon: <PixelFlame color={TONE_HEX[s.online ? 'ok' : 'panne']} /> })),
            ]}
          />
        )}
        <div role="group" aria-label={t('chart.period')} className="flex rounded-md border border-line p-[3px]">
          {RANGES.map((r) => (
            <button
              key={r}
              type="button"
              aria-pressed={range === r}
              onClick={() => setRange(r)}
              className={`rounded px-2 py-[3px] text-[11px] ${range === r ? 'bg-line font-medium text-fg' : 'text-muted hover:text-fg'}`}
            >
              {t(`attacks.ranges.${r}`)}
            </button>
          ))}
        </div>
      </Rise>

      {!report ? (
        <p className="text-muted">{t('common.loading')}</p>
      ) : (
        <>
          {report.total === 0 ? (
            <Rise index={1}>
              <Panel className="px-5 py-4 text-muted">{t('attacks.empty')}</Panel>
            </Rise>
          ) : (
            <Figures report={report} />
          )}
          <Rise index={6}>
            <Sources sources={report.servers} servers={servers} />
          </Rise>
        </>
      )}
    </div>
  )
}

/** Everything the period's attempts show, when there are some. */
function Figures({ report }: { report: AttackReport }) {
  const { t } = useTranslation()
  const format = useFormat()
  const errorText = useApiError()
  const now = useNow(30_000)
  const { data: bans } = useBans()
  const lift = useLiftBan()
  const [banning, setBanning] = useState<string | null>(null)
  const banOf = new Map<string, Ban>(bans?.bans.map((b) => [b.address, b]))
  const placed = report.geoip.cities
  const place = (p: AttackPlace | null) => {
    if (!p) return undefined
    const country = p.country ? format.region(p.country) : null
    const where = p.city && country ? t('attacks.place', { city: p.city, country }) : p.city || country
    return [where || t('attacks.unknownPlace'), p.network].filter(Boolean).join(' · ')
  }

  return (
    <>
      <Rise index={1} className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <Stat label={t('attacks.stats.attempts')} value={format.integer(report.total)} />
        <Stat label={t('network.addresses')} value={format.integer(report.addresses)} />
        <Stat label={t('attacks.stats.countries')} value={placed ? format.integer(report.countries.length) : '—'} />
        <Stat label={t('attacks.stats.hosting')} value={report.hosting_percent === null ? '—' : format.percent(report.hosting_percent)} />
      </Rise>

      <Rise index={2} className="grid grid-cols-1 gap-6 xl:grid-cols-[minmax(0,1fr)_320px]">
        <Panel className="flex flex-col gap-4 px-5 py-5">
          <h2 className="text-[14px] font-medium">{t('attacks.map')}</h2>
          {placed ? (
            <>
              <Suspense fallback={<div className="aspect-[360/142] w-full" />}>
                <WorldMap
                  countries={report.countries}
                  label={t('attacks.mapLabel')}
                  describe={(c) => `${format.region(c.code)} · ${t('attacks.attempts', { count: c.count })}`}
                />
              </Suspense>
              {report.countries.length > 0 && (
                <ul className="flex flex-wrap gap-x-5 gap-y-1 text-[12px]">
                  {report.countries.slice(0, 6).map((c) => (
                    <li key={c.code} className="flex items-baseline gap-2">
                      <span>{format.region(c.code)}</span>
                      <span className="text-muted tabular-nums">{format.integer(c.count)}</span>
                    </li>
                  ))}
                </ul>
              )}
            </>
          ) : (
            <p className="text-muted">{t(report.geoip.updates ? 'attacks.geoip.pending' : 'attacks.geoip.off')}</p>
          )}
          {(report.geoip.cities || report.geoip.networks) && (
            <p className="text-[11px] text-muted">
              <Trans
                i18nKey="attacks.geoip.attribution"
                components={{ a: <a href="https://db-ip.com" target="_blank" rel="noreferrer noopener" className="underline decoration-dotted underline-offset-2 hover:text-braise" /> }}
              />
            </p>
          )}
        </Panel>
        <Kinds report={report} />
      </Rise>

      <Rise index={3}>
        <Timeline report={report} />
      </Rise>

      <Rise index={4} className="grid grid-cols-1 gap-6 xl:grid-cols-2">
        <TopList
          title={t('attacks.top.addresses')}
          rows={report.top_addresses.map((a) => {
            const ban = banOf.get(a.address)
            return {
              key: a.address,
              main: a.address,
              sub: (
                <>
                  <span className="truncate">
                    {[place(a.place), format.list([...new Set(a.kinds.map((k) => t(`attacks.sources.${SOURCE_OF[k]}`)))])].filter(Boolean).join(' · ')}
                  </span>
                  {a.place?.hosting && <HostingTag />}
                  {ban && <BannedTag until={ban.until} />}
                </>
              ),
              count: a.count,
              aside: <time dateTime={a.last_seen} title={format.dateTime(a.last_seen)}>{t('attacks.lastAttempt', { ago: format.ago(a.last_seen, now) })}</time>,
              error: lift.error && lift.variables === a.address ? errorText(lift.error) : undefined,
              // Your own address can't be banned.
              action: !bans ? undefined : ban ? (
                <button
                  type="button"
                  className={CHIP}
                  disabled={lift.isPending}
                  aria-label={t('security.bans.liftNamed', { address: a.address })}
                  onClick={() => lift.mutate(a.address)}
                >
                  {t('security.bans.lift')}
                </button>
              ) : a.address !== bans.your_address ? (
                <button type="button" className={CHIP} aria-label={t('security.bans.banNamed', { address: a.address })} onClick={() => setBanning(a.address)}>
                  {t('security.bans.dialog.confirm')}
                </button>
              ) : undefined,
            }
          })}
        />
        <TopList
          title={t('attacks.top.networks')}
          mono={false}
          rows={report.top_networks.map((n) => ({
            key: String(n.asn),
            main: n.name ?? `AS${n.asn}`,
            sub: (
              <>
                <span className="truncate">{[`AS${n.asn}`, t('attacks.addressCount', { count: n.addresses })].join(' · ')}</span>
                {n.hosting && <HostingTag />}
              </>
            ),
            count: n.count,
          }))}
        />
      </Rise>

      <Rise index={5} className="grid grid-cols-1 gap-6 xl:grid-cols-2">
        <TopList title={t('attacks.top.usernames')} rows={report.top_usernames.map((u) => ({ key: u.value, main: u.value, count: u.count }))} />
        <TopList title={t('attacks.top.paths')} rows={report.top_paths.map((p) => ({ key: p.value, main: p.value, count: p.count }))} />
      </Rise>
      {banning && bans && <BanDialog yourAddress={bans.your_address} address={banning} onClose={() => setBanning(null)} />}
    </>
  )
}
