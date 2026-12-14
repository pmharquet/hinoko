import { Link } from '@tanstack/react-router'
import { Lock, Network } from 'lucide-react'
import { Trans, useTranslation } from 'react-i18next'
import { useProjects } from '../api/projects'
import { useProxy } from '../api/proxy'
import { useVpnStatus } from '../api/vpn'
import type { CertificateInfo, DomainOverlap, DomainProblem, DomainSummary, HttpsCheck, OriginCheck } from '../api/types'
import { DocsLink } from '../components/DocsLink'
import type { DocsSection } from '../lib/docs'
import { isWildcard, outdatedPublication, redirectTarget } from '../lib/domains'
import { useFormat } from '../lib/format'
import { ContainerProxy } from './ContainerProxy'

/** A domain's name: a link to open it, except a wildcard, which names no site. */
export function DomainName({ hostname }: { hostname: string }) {
  const className = 'min-w-0 truncate font-mono text-[13px] font-medium'
  if (isWildcard(hostname)) return <span className={className}>{hostname}</span>
  return (
    <a href={`https://${hostname}`} target="_blank" rel="noreferrer noopener" className={`${className} hover:text-braise`}>
      {hostname}
    </a>
  )
}

/** Marks a domain behind the hinoko sign-in: closed outside the tunnel when the hub only answers inside it. */
export function ProtectedChip({ shown }: { shown: boolean }) {
  const { t } = useTranslation()
  const closed = useVpnStatus()?.vpn_only ?? false
  if (!shown) return null
  return (
    <span
      className="flex items-center gap-[5px] rounded-md border border-line px-[6px] py-[1px] text-[11px] text-muted"
      title={closed ? t('gate.closedHint') : t('gate.protectedHint')}
    >
      <Lock className="size-[11px]" aria-hidden="true" />
      {closed ? t('gate.closed') : t('gate.protected')}
    </span>
  )
}

/** What the last check of a domain found, one fact per line. Behind a CDN, the HTTPS answer and certificate seen through it (the CDN's edge), then the origin's: the project's server itself. */
export function DomainFacts({ domain }: { domain: DomainSummary }) {
  const { t } = useTranslation()
  const { check } = domain
  if (!check) return <p className="text-muted">{t('domains.notChecked')}</p>

  const { https, certificate: cert } = check
  const [first, second, ...more] = check.addresses
  const addresses = [first, second].filter(Boolean).join(', ')
  const cdn = check.cdn ? t(`cdn.${check.cdn}`) : null
  const pointing = cdn
    ? t('domains.behindCdn', { cdn })
    : check.points_to_server === null
      ? t('domains.pointsUnknown')
      : check.points_to_server
        ? t('domains.pointsYes')
        : t('domains.pointsNo')
  // Only what was found for the port the domain has now.
  const container = check.port?.port === domain.port ? check.port?.container : null

  return (
    <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-[3px] text-[11.5px]">
      {check.probe && (
        <Fact label={t('domains.factProbe')}>
          <span className="font-mono" title={t('domains.probeHint')}>
            {check.probe}
          </span>
        </Fact>
      )}
      <Fact label={t('domains.factDns')}>
        {addresses ? (
          <span className="font-mono" title={check.addresses.join('\n')}>
            {addresses}
            {more.length > 0 && <span className="text-muted"> {t('domains.moreAddresses', { count: more.length })}</span>}
          </span>
        ) : (
          <span className="text-muted">{t('domains.noAddress')}</span>
        )}
      </Fact>
      <Fact label={t('domains.factServer')}>{pointing}</Fact>
      {https && (
        <Fact label={cdn ? t('domains.factHttpsCdn', { cdn }) : t('domains.factHttps')}>
          <HttpsAnswer https={https} />
        </Fact>
      )}
      {cert && (
        <Fact label={cdn ? t('domains.factCertificateCdn', { cdn }) : t('domains.factCertificate')}>
          <CertificateDetail cert={cert} />
        </Fact>
      )}
      {cdn && https && <OriginFacts origin={check.origin} />}
      {container && domain.port !== null && (
        <Fact label={t('domains.factContainer')}>
          <span className="font-mono" title={t('domains.containerHint', { port: domain.port })}>
            {container}
          </span>
        </Fact>
      )}
    </dl>
  )
}

/** The status of `GET /` and how long it took, or that nothing answered: the proxy closed the hub's request, on a domain the hub isn't allowed to reach. */
function HttpsAnswer({ https }: { https: HttpsCheck }) {
  const { t } = useTranslation()
  if (https.error === 'hub_not_allowed') {
    return (
      <span className="text-muted" title={t('domains.hubNotAllowedHint')}>
        {t('domains.hubNotAllowed')}
      </span>
    )
  }
  if (https.status === null) return <span className="text-muted">{t('domains.noAnswer')}</span>
  return <>{t('domains.http', { code: https.status, ms: https.latency_ms ?? 0 })}</>
}

/** Who issued a certificate and until when; what its verification said, when it failed. */
function CertificateDetail({ cert }: { cert: CertificateInfo }) {
  const { t } = useTranslation()
  const format = useFormat()
  return <span title={cert.error ?? undefined}>{t('domains.certDetail', { issuer: cert.issuer, date: format.date(cert.not_after) })}</span>
}

/** Behind a CDN, what the project's server answered itself, at its public addresses; or that it could not be asked, none being known. */
function OriginFacts({ origin }: { origin: OriginCheck | null }) {
  const { t } = useTranslation()
  if (!origin) {
    return (
      <Fact label={t('domains.factHttpsOrigin')}>
        <span className="text-muted">{t('domains.originNotChecked')}</span>
      </Fact>
    )
  }
  const { https, certificate: cert } = origin
  const where = t('domains.originHint', { addresses: origin.addresses.join(', ') })
  const reason = https.error ? t(`domainProblem.${https.error}`, { port: 443 }) : null
  return (
    <>
      <Fact label={t('domains.factHttpsOrigin')}>
        <span title={reason ? `${where}\n${reason}` : where}>
          <HttpsAnswer https={https} />
        </span>
      </Fact>
      {cert && (
        <Fact label={t('domains.factCertificateOrigin')}>
          <CertificateDetail cert={cert} />
        </Fact>
      )}
    </>
  )
}

function Fact({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <>
      <dt className="text-muted">{label}</dt>
      <dd className="min-w-0 truncate">{children}</dd>
    </>
  )
}

/** The problems the docs explain further. */
const PROBLEM_DOCS: Partial<Record<DomainProblem, DocsSection>> = { origin_blocked: 'behindCdn' }

/** The reasons a domain is not ok. */
export function DomainProblems({ domain }: { domain: DomainSummary }) {
  const { t } = useTranslation()
  if (domain.problems.length === 0) return null
  return (
    <ul className={`flex flex-col gap-[2px] text-[11.5px] ${domain.status === 'down' ? 'text-panne' : 'text-attention'}`}>
      {domain.problems.map((problem) => {
        const docs = PROBLEM_DOCS[problem]
        return (
          <li key={problem}>
            {problem === 'port_other_project' ? <OtherProjectPort domain={domain} /> : t(`domainProblem.${problem}`, { port: domain.port ?? '' })}
            {docs && (
              <span className="ms-1">
                <DocsLink section={docs} />
              </span>
            )}
          </li>
        )
      })}
    </ul>
  )
}

/** The domain's port is published by a container of another project: which one, with a link to it. */
function OtherProjectPort({ domain }: { domain: DomainSummary }) {
  const { t } = useTranslation()
  const { data: projects = [] } = useProjects()
  const found = domain.check?.port
  const projectId = found?.container_project
  const project = projects.find((p) => p.id === projectId)?.name ?? t('domainOverlap.otherProject')
  const link = projectId ? <ProjectLink projectId={projectId} /> : <span />
  return (
    <Trans
      i18nKey="domainProblem.port_other_project"
      values={{ port: domain.port ?? '', container: found?.container ?? '', project }}
      components={{ b: <b className="font-mono font-medium" />, a: link }}
    />
  )
}

/** Another project, named inside a sentence. */
function ProjectLink({ projectId, children }: { projectId: string; children?: React.ReactNode }) {
  return (
    <Link to="/projets/$projectId" params={{ projectId }} className="underline decoration-dotted underline-offset-2 hover:text-braise">
      {children}
    </Link>
  )
}

/** Whether the reverse proxy of the project's server routes the domain, or why not; nothing while that proxy is disabled. */
export function DomainProxy({ domain }: { domain: DomainSummary }) {
  const { t } = useTranslation()
  const { data: projects = [] } = useProjects()
  const serverId = projects.find((p) => p.id === domain.project_id)?.server_id
  const { data: proxy } = useProxy(serverId ?? '', !!serverId && !!domain.proxy)
  if (!domain.proxy) return null
  const link = serverId ? (
    <Link to="/serveurs/$serverId" params={{ serverId }} className="underline decoration-dotted underline-offset-2 hover:text-braise" />
  ) : (
    <span />
  )
  if (domain.container) return <ContainerProxy domain={domain} container={domain.container} serverId={serverId} link={link} />
  // The hub leaves it out for an agent too old to apply its limits.
  const publication = outdatedPublication(proxy, domain) ?? domain.proxy
  return (
    <p className="flex items-start gap-2 text-[11.5px] text-muted">
      <Network className="mt-[2px] size-[12px] shrink-0" aria-hidden="true" />
      <span>
        {publication === 'published' ? (
          domain.redirect ? (
            <Trans
              i18nKey="domainProxy.publishedRedirect"
              values={{ to: redirectTarget(domain.redirect.to) }}
              components={{ a: link, b: <b className="font-mono font-medium" /> }}
            />
          ) : (
            <Trans i18nKey="domainProxy.published" values={{ port: domain.port ?? '' }} components={{ a: link }} />
          )
        ) : (
          <Trans
            i18nKey="domainProxy.notPublished"
            values={{ reason: t(`proxy.publication.${publication}`, { port: domain.port ?? '' }) }}
            components={{ a: link }}
          />
        )}
      </span>
    </p>
  )
}

/** The other domains this one collides with, with their project and port: covering the same names (a wildcard and a name right below it), or leading to the same port of the server from another project. */
export function DomainOverlaps({ domain }: { domain: DomainSummary }) {
  if (domain.overlaps.length === 0) return null
  return (
    <ul className="flex flex-col gap-[2px] text-[11.5px] text-attention">
      {domain.overlaps.map((overlap) => (
        <li key={`${overlap.kind}-${overlap.domain_id}`}>
          <Overlap domain={domain} overlap={overlap} />
        </li>
      ))}
    </ul>
  )
}

function Overlap({ domain, overlap }: { domain: DomainSummary; overlap: DomainOverlap }) {
  const { t } = useTranslation()
  const { data: projects = [] } = useProjects()
  const sameProject = overlap.project_id === domain.project_id
  const project = sameProject ? t('domainOverlap.sameProject') : (projects.find((p) => p.id === overlap.project_id)?.name ?? t('domainOverlap.otherProject'))
  const link = sameProject ? <span /> : <ProjectLink projectId={overlap.project_id} />
  const components = { b: <b className="font-mono font-medium" />, a: link }
  if (overlap.kind === 'port_shared') {
    return <Trans i18nKey="domainOverlap.portShared" values={{ name: overlap.hostname, project, port: overlap.port ?? '' }} components={components} />
  }
  const port = overlap.redirect
    ? t('domainTarget.redirectValue', { to: redirectTarget(overlap.redirect.to) })
    : overlap.container
    ? t('domainTarget.value', { service: overlap.container.service, port: overlap.container.port })
    : overlap.port === null
      ? t('domainOverlap.noPort')
      : t('domainOverlap.port', { port: overlap.port })
  const key = overlap.kind === 'redundant' ? 'domainOverlap.redundant' : isWildcard(domain.hostname) ? 'domainOverlap.onWildcard' : 'domainOverlap.onName'
  return <Trans i18nKey={key} values={{ name: overlap.hostname, project, port }} components={components} />
}
