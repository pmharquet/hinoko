import { Link } from '@tanstack/react-router'
import { ArrowRight, RotateCw } from 'lucide-react'
import { useState } from 'react'
import { Trans, useTranslation } from 'react-i18next'
import { useProjects } from '../api/projects'
import { useProxy, useSetProxy } from '../api/proxy'
import type { PortHolder, ProxyDomain, ProxyError, ProxyOverview, ServerSummary } from '../api/types'
import { Dialog } from '../components/Dialog'
import { DocsLink } from '../components/DocsLink'
import { Panel } from '../components/Panel'
import { StatusPill } from '../components/StatusPill'
import { ReachMark } from '../domains/ContainerProxy'
import { DomainName, ProtectedChip } from '../domains/DomainFacts'
import { useApiError } from '../lib/apiError'
import { redirectTarget } from '../lib/domains'
import { CODE, CONFIRM, DANGER, SECONDARY } from '../lib/styles'
import type { Tone } from '../lib/tones'
import { AccessLog } from './AccessLog'

type StateKey = 'applying' | 'running' | 'stopped' | 'failed' | 'unavailable'

/** The proxy's state as its pill shows it: what the agent said, or that a change is on its way; none when the agent did not answer. */
function stateOf(proxy: ProxyOverview): { tone: Tone; key: StateKey } | null {
  const { status } = proxy
  if (proxy.applying) return { tone: 'encours', key: 'applying' }
  if (!status) return null
  switch (status.state) {
    case 'running':
      // A change it refused: it keeps the routes it had.
      return { tone: status.error ? 'attention' : 'ok', key: 'running' }
    case 'stopped':
      return { tone: 'veille', key: 'stopped' }
    case 'failed':
      return { tone: 'panne', key: 'failed' }
    case 'unavailable':
      return { tone: proxy.enabled ? 'panne' : 'veille', key: 'unavailable' }
  }
}

/** The reverse proxy hinoko runs on the server: its state, its routes, and enabling or disabling it. */
export function ProxyPanel({ server }: { server: ServerSummary }) {
  const { t } = useTranslation()
  const errorText = useApiError()
  const { data: proxy, error } = useProxy(server.id)
  const set = useSetProxy(server.id)
  const [confirming, setConfirming] = useState(false)
  const online = server.online
  const state = proxy && online ? stateOf(proxy) : null
  const status = online ? proxy?.status : null
  // Failed, or no answer at all: the same setting, sent again.
  const retry = !!proxy && !proxy.applying && (status ? proxy.enabled && !!status.error : true)

  return (
    <section className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
        <h2 className="text-[14px] font-medium">{t('proxy.title')}</h2>
        {state && (
          <StatusPill tone={state.tone} flame>
            {t(`proxy.state.${state.key}`)}
          </StatusPill>
        )}
        {status?.state === 'running' && status.image && <span className="truncate font-mono text-[11px] text-muted">{status.image}</span>}
        <span className="flex-1" />
        {proxy && online && retry && (
          <button type="button" className={`${SECONDARY} flex items-center gap-2`} disabled={set.isPending} onClick={() => set.mutate(proxy.enabled)}>
            <RotateCw className={`size-[12px] ${set.isPending ? 'animate-spin' : ''}`} />
            {t('common.retry')}
          </button>
        )}
        {proxy && online && (
          <button type="button" className={SECONDARY} onClick={() => setConfirming(true)}>
            {proxy.enabled ? t('common.disable') : t('common.enable')}
          </button>
        )}
      </div>
      <Panel>
        {!proxy ? (
          <p className={`px-5 py-4 ${error ? 'text-panne' : 'text-muted'}`} role={error ? 'alert' : undefined}>
            {error ? errorText(error) : t('common.loading')}
          </p>
        ) : (
          <Body proxy={proxy} online={online} />
        )}
        {set.isError && (
          <p role="alert" className="border-t border-line px-5 py-3 text-panne">
            {errorText(set.error)}
          </p>
        )}
      </Panel>
      {confirming && proxy && <ConfirmDialog server={server} proxy={proxy} onClose={() => setConfirming(false)} />}
    </section>
  )
}

function Body({ proxy, online }: { proxy: ProxyOverview; online: boolean }) {
  const { t } = useTranslation()
  if (!online) return <p className="px-5 py-4 text-muted">{t('proxy.offline')}</p>
  const { status } = proxy
  if (!status && !proxy.applying) return <p className="px-5 py-4 text-muted">{t('proxy.noAnswer')}</p>
  const published = proxy.domains.filter((d) => d.publication === 'published')
  const others = proxy.domains.filter((d) => d.publication !== 'published')
  return (
    <>
      {!proxy.enabled && (
        <p className="px-5 py-4 text-muted">
          {t('proxy.intro')} <DocsLink section="reverseProxy" />
        </p>
      )}
      {status?.error && (proxy.enabled || status.state === 'unavailable') && (
        <div role={proxy.enabled ? 'alert' : undefined} className={`flex flex-col gap-2 border-t border-line px-5 py-4 first:border-t-0 ${proxy.enabled ? 'text-panne' : 'text-muted'}`}>
          <ErrorText error={status.error} kept={status.state === 'running'} />
        </div>
      )}
      {proxy.enabled &&
        (proxy.domains.length === 0 ? (
          <p className="border-t border-line px-5 py-4 text-muted first:border-t-0">{t('proxy.noDomains')}</p>
        ) : (
          <>
            {published.length > 0 && (
              <DomainList title={t('proxy.routes', { count: published.length })}>
                {published.map((d) => (
                  <DomainRow key={d.domain_id} domain={d}>
                    <ArrowRight className="size-[12px] shrink-0 text-muted" aria-hidden="true" />
                    <span className="font-mono text-[11.5px]">
                      {d.redirect
                        ? t('domainTarget.redirectValue', { to: redirectTarget(d.redirect.to) })
                        : d.container
                          ? t('domainTarget.value', { service: d.container.service, port: d.container.port })
                          : t('domainPort.value', { port: d.port ?? '' })}
                    </span>
                    {d.container && <ReachMark reach={status?.containers?.find((c) => c.hostname === d.hostname)?.reach} service={d.container.service} />}
                  </DomainRow>
                ))}
              </DomainList>
            )}
            {others.length > 0 && (
              <DomainList title={t('proxy.notRouted', { count: others.length })}>
                {others.map((d) => (
                  <DomainRow key={d.domain_id} domain={d}>
                    <span className="text-[11.5px] text-muted">{t(`proxy.publication.${d.publication}`, { port: d.port ?? '' })}</span>
                  </DomainRow>
                ))}
              </DomainList>
            )}
          </>
        ))}
      {proxy.enabled && <AccessLog proxy={proxy} />}
    </>
  )
}

function DomainList({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div className="border-t border-line first:border-t-0">
      <h3 className="px-5 pt-3 text-[11px] font-medium tracking-wide text-muted uppercase">{title}</h3>
      <ul className="flex flex-col pb-1">{children}</ul>
    </div>
  )
}

function DomainRow({ domain, children }: { domain: ProxyDomain; children: React.ReactNode }) {
  const { data: projects = [] } = useProjects()
  const project = projects.find((p) => p.id === domain.project_id)
  return (
    <li className="flex flex-wrap items-center gap-x-3 gap-y-1 px-5 py-[9px]">
      <DomainName hostname={domain.hostname} />
      <ProtectedChip shown={domain.protected} />
      {children}
      <span className="flex-1" />
      {project && (
        <Link to="/projets/$projectId" params={{ projectId: project.id }} className="truncate text-[11.5px] text-muted hover:text-braise">
          {project.name}
        </Link>
      )}
    </li>
  )
}

/** Why the proxy failed or cannot run; `kept`: it still runs, with the routes it had. */
function ErrorText({ error, kept }: { error: ProxyError; kept: boolean }) {
  const { t } = useTranslation()
  switch (error.kind) {
    case 'ports_taken':
      return (
        <>
          <p>{t('proxy.error.ports_taken', { count: error.holders.length })}</p>
          <ul className="flex flex-col gap-[2px] text-[11.5px]">
            {error.holders.map((h) => (
              <li key={`${h.port}-${h.container ?? h.pid ?? h.process}`}>
                <span className="font-mono">{h.port}</span> · <Holder holder={h} />
              </li>
            ))}
          </ul>
          <p>
            {t('proxy.error.stopHolders', { count: error.holders.length })} <DocsLink section="proxyNotStarting" />
          </p>
        </>
      )
    case 'docker':
      return (
        <>
          <p>{t('proxy.error.docker')}</p>
          <Output text={error.message} />
        </>
      )
    case 'caddy':
      return (
        <>
          <p>
            {t(kept ? 'proxy.error.caddyKept' : 'proxy.error.caddy')} {!kept && <DocsLink section="proxyNotStarting" />}
          </p>
          <Output text={error.message} />
        </>
      )
    case 'exited':
      return (
        <>
          <p>{t('proxy.error.exited')}</p>
          <Output text={error.output} />
          <p>
            {t('proxy.error.exitedNext')} <DocsLink section="proxyNotStarting" />
          </p>
        </>
      )
    case 'no_host_root':
      return (
        <p>
          {t('proxy.error.no_host_root')} <DocsLink section="addServer" />
        </p>
      )
    default:
      return <p>{t(`proxy.error.${error.kind}`)}</p>
  }
}

/** What Docker, Caddy or the proxy's own output said, as they said it. */
function Output({ text }: { text: string }) {
  if (!text) return null
  return (
    <div className="max-h-48 overflow-y-auto">
      <pre className={CODE}>{text}</pre>
    </div>
  )
}

function Holder({ holder }: { holder: PortHolder }) {
  const { t } = useTranslation()
  const name = <span className="font-mono" />
  if (holder.container) return <Trans i18nKey="proxy.holder.container" values={{ name: holder.container }} components={{ b: name }} />
  if (holder.process && holder.pid !== null) return <Trans i18nKey="proxy.holder.process" values={{ name: holder.process, pid: holder.pid }} components={{ b: name }} />
  if (holder.process) return <span className="font-mono">{holder.process}</span>
  return <>{t('proxy.holder.unknown')}</>
}

/** Enabling or disabling the proxy, once its effects are told. */
function ConfirmDialog({ server, proxy, onClose }: { server: ServerSummary; proxy: ProxyOverview; onClose: () => void }) {
  const { t } = useTranslation()
  const errorText = useApiError()
  const set = useSetProxy(server.id)
  const enabling = !proxy.enabled
  const routed = proxy.domains.filter((d) => d.publication === 'published').length
  const strong = { b: <span className="font-medium text-fg" /> }
  return (
    <Dialog
      title={t(enabling ? 'proxy.enableTitle' : 'proxy.disableTitle', { name: server.name })}
      onClose={onClose}
      className="max-w-[520px]"
      footer={
        <>
          <button type="button" className={SECONDARY} onClick={onClose}>
            {t('common.cancel')}
          </button>
          <button type="button" className={enabling ? CONFIRM : DANGER} disabled={set.isPending} onClick={() => set.mutate(enabling, { onSuccess: onClose })}>
            {enabling ? (set.isPending ? t('proxy.enabling') : t('common.enable')) : set.isPending ? t('proxy.disabling') : t('common.disable')}
          </button>
        </>
      }
    >
      {enabling ? (
        <div className="flex flex-col gap-3">
          <p>
            <Trans i18nKey="proxy.enableBody" components={strong} />
          </p>
          <p>{t('proxy.enableRoutes')}</p>
          <p>
            {t('proxy.enableSetup')} <DocsLink section="reverseProxy" />
          </p>
          <p className="text-fg">{routed > 0 ? t('proxy.enableCount', { count: routed }) : t('proxy.enableNone')}</p>
        </div>
      ) : (
        <p>
          <Trans i18nKey="proxy.disableBody" components={strong} />
        </p>
      )}
      {set.isError && (
        <p role="alert" className="mt-3 text-panne">
          {errorText(set.error)}
        </p>
      )}
    </Dialog>
  )
}
