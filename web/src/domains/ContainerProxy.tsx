import type { TFunction } from 'i18next'
import { Box, Network } from 'lucide-react'
import type { ReactElement } from 'react'
import { Trans, useTranslation } from 'react-i18next'
import { useSetDomainSticky } from '../api/domains'
import { useProxy } from '../api/proxy'
import type { ContainerReach, DomainContainer, DomainSummary } from '../api/types'
import { DocsLink } from '../components/DocsLink'
import { useApiError } from '../lib/apiError'
import { outdatedPublication } from '../lib/domains'

/** Where the proxy reaches a route's container, or why it answers 502 instead. */
function reachText(reach: ContainerReach, service: string, t: TFunction): string {
  switch (reach.kind) {
    case 'reached':
      return t(reach.replicas > 1 ? 'domainReach.reachedSpread' : 'domainReach.reached', {
        container: reach.container,
        address: reach.address,
        network: reach.network,
        replicas: reach.replicas,
      })
    case 'missing':
      return t('domainReach.missing', { service })
    case 'stopped':
      return t('domainReach.stopped', { container: reach.container })
    case 'unreachable':
      return t('domainReach.unreachable', { container: reach.container, networks: reach.networks.join(', ') || t('domainReach.noNetwork') })
  }
}

/** The switch that keeps a visitor on the same container when the service runs several. */
function StickyToggle({ domain }: { domain: DomainSummary }) {
  const { t } = useTranslation()
  const errorText = useApiError()
  const set = useSetDomainSticky(domain.id)
  return (
    <div className="flex flex-col gap-1">
      <label className="flex items-center gap-2 text-[11.5px]">
        <input type="checkbox" className="accent-braise" checked={domain.sticky} disabled={set.isPending} onChange={(e) => set.mutate(e.target.checked)} />
        {t('domainSticky.label')}
      </label>
      <p className="text-[11.5px] text-muted">
        {t('domainSticky.hint')} <DocsLink section="domainContainers" />
      </p>
      {set.isError && (
        <p role="alert" className="text-[11.5px] text-panne">
          {errorText(set.error)}
        </p>
      )}
    </div>
  )
}

/** Whether the reverse proxy routes a domain to its container, and where the agent found that container; nothing while the proxy is disabled. */
export function ContainerProxy({ domain, container, serverId, link }: { domain: DomainSummary; container: DomainContainer; serverId: string | undefined; link: ReactElement }) {
  const { t } = useTranslation()
  const { data: proxy } = useProxy(serverId ?? '', !!serverId && !!domain.proxy)
  if (!domain.proxy) return null
  // The hub leaves it out for an agent too old to route to a container, or to apply its limits.
  const publication = outdatedPublication(proxy, domain) ?? domain.proxy
  const reach = publication === 'published' ? proxy?.status?.containers?.find((c) => c.hostname === domain.hostname)?.reach : undefined

  return (
    <>
      <p className="flex items-start gap-2 text-[11.5px] text-muted">
        <Network className="mt-[2px] size-[12px] shrink-0" aria-hidden="true" />
        <span>
          {publication === 'published' ? (
            <Trans
              i18nKey="domainProxy.publishedContainer"
              values={{ service: container.service, port: container.port }}
              components={{ a: link, b: <b className="font-mono font-medium" /> }}
            />
          ) : (
            <Trans i18nKey="domainProxy.notPublished" values={{ reason: t(`proxy.publication.${publication}`, { port: '' }) }} components={{ a: link }} />
          )}
        </span>
      </p>
      {reach && (
        <p className={`flex items-start gap-2 text-[11.5px] ${reach.kind === 'reached' ? 'text-muted' : 'text-attention'}`}>
          <Box className="mt-[2px] size-[12px] shrink-0" aria-hidden="true" />
          <span>
            {reachText(reach, container.service, t)}
            {reach.kind === 'unreachable' && (
              <>
                {' '}
                <DocsLink section="domainContainers" />
              </>
            )}
          </span>
        </p>
      )}
      <StickyToggle domain={domain} />
    </>
  )
}

/** On a route to a container that the proxy does not reach: that it answers 502, and why. */
export function ReachMark({ reach, service }: { reach: ContainerReach | undefined; service: string }) {
  const { t } = useTranslation()
  if (!reach || reach.kind === 'reached') return null
  return (
    <span className="text-[11.5px] text-attention" title={reachText(reach, service, t)}>
      {t('domainReach.answers502')}
      <span className="sr-only">{reachText(reach, service, t)}</span>
    </span>
  )
}
