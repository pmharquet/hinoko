import { Link } from '@tanstack/react-router'
import { useTranslation } from 'react-i18next'
import { useDomains } from '../api/domains'
import { useServers } from '../api/hub'
import { useProjects } from '../api/projects'
import { useVpnStatus } from '../api/vpn'
import { HubError } from '../components/HubError'
import { Panel } from '../components/Panel'
import { Rise } from '../components/Rise'
import { StatusPill } from '../components/StatusPill'
import { DomainFacts, DomainName, DomainOverlaps, DomainProblems, DomainProxy, ProtectedChip } from '../domains/DomainFacts'
import { byUrgency, domainTone, redirectTarget } from '../lib/domains'
import { useFormat } from '../lib/format'
import { useNow } from '../lib/useNow'
import { ServerNetworkPanel } from '../network/ServerNetworkPanel'
import { TunnelZonesPanel } from '../network/TunnelZonesPanel'

/** The domains of every project and their checks, the tunnel's zones in tunnel-only mode, and each server's addresses and listening ports. */
export function NetworkPage() {
  const { t } = useTranslation()
  const { data: domains, isError, isFetching, refetch } = useDomains()
  const { data: servers } = useServers()
  const { data: projects = [] } = useProjects()
  const tunnelOnly = useVpnStatus()?.vpn_only ?? false
  const format = useFormat()
  const now = useNow(30_000)

  if (isError && !domains) return <HubError onRetry={() => void refetch()} retrying={isFetching} />
  const sorted = [...(domains ?? [])].sort(byUrgency)

  return (
    <div className="flex flex-col gap-6 px-4 pt-7 pb-10 sm:px-6 lg:px-9 lg:pt-9">
      <Rise index={0}>
        <h1 className="text-[26px] leading-[1.3] font-semibold">{t('nav.network')}</h1>
      </Rise>

      <Rise index={1} className="flex flex-col gap-4">
        <div className="flex items-center gap-2">
          <h2 className="text-[14px] font-medium">{t('domains.title')}</h2>
          {sorted.length > 0 && <span className="text-[11px] text-muted">{sorted.length}</span>}
        </div>
        <Panel>
          {!domains ? (
            <p className="px-5 py-4 text-muted">{t('common.loading')}</p>
          ) : sorted.length === 0 ? (
            <p className="px-5 py-4 text-muted">{t('network.noDomains')}</p>
          ) : (
            <ul className="flex flex-col">
              {sorted.map((d) => {
                const project = projects.find((p) => p.id === d.project_id)
                const checkedAt = d.check?.checked_at
                return (
                  <li key={d.id} className="flex flex-col gap-2 border-t border-line px-5 py-[13px] first:border-t-0">
                    <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                      <DomainName hostname={d.hostname} />
                      <ProtectedChip shown={d.protected} />
                      <StatusPill tone={domainTone(d.status)} flame>
                        {t(`domainStatus.${d.status}`)}
                      </StatusPill>
                      {d.redirect ? (
                        <span className="font-mono text-[11px] text-muted">{t('domainTarget.redirectValue', { to: redirectTarget(d.redirect.to) })}</span>
                      ) : d.container ? (
                        <span className="font-mono text-[11px] text-muted">{t('domainTarget.value', { service: d.container.service, port: d.container.port })}</span>
                      ) : (
                        d.port !== null && <span className="font-mono text-[11px] text-muted">{t('domainPort.value', { port: d.port })}</span>
                      )}
                      <span className="flex-1" />
                      {project && (
                        <Link to="/projets/$projectId" params={{ projectId: project.id }} className="truncate text-[11.5px] text-muted hover:text-braise">
                          {project.name}
                        </Link>
                      )}
                      {checkedAt && (
                        <time dateTime={checkedAt} title={format.dateTime(checkedAt)} className="text-[11px] text-muted">
                          {t('domains.checkedAgo', { ago: format.ago(checkedAt, now) })}
                        </time>
                      )}
                    </div>
                    <DomainFacts domain={d} />
                    <DomainProblems domain={d} />
                    <DomainOverlaps domain={d} />
                    <DomainProxy domain={d} />
                  </li>
                )
              })}
            </ul>
          )}
        </Panel>
      </Rise>

      {tunnelOnly && (
        <Rise index={2}>
          <TunnelZonesPanel />
        </Rise>
      )}

      <Rise index={tunnelOnly ? 3 : 2} className="flex flex-col gap-4">
        <h2 className="text-[14px] font-medium">{t('network.servers')}</h2>
        {!servers ? (
          <p className="text-muted">{t('common.loading')}</p>
        ) : servers.length === 0 ? (
          <Panel className="px-5 py-4 text-muted">{t('network.noServers')}</Panel>
        ) : (
          servers.map((s) => <ServerNetworkPanel key={s.id} server={s} now={now} />)
        )}
      </Rise>
    </div>
  )
}
