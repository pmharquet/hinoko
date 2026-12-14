import { useLocation } from '@tanstack/react-router'
import { RotateCw } from 'lucide-react'
import { useEffect, useRef } from 'react'
import { useTranslation } from 'react-i18next'
import { SECURITY_ANCHOR, useCheckSecurity, useServerSecurity } from '../api/serverSecurity'
import type { ExposedPort, SecurityCheck, SecurityCheckId, SecurityStatus, ServerSummary } from '../api/types'
import { DocsLink } from '../components/DocsLink'
import { Panel } from '../components/Panel'
import { StatusPill } from '../components/StatusPill'
import { useApiError } from '../lib/apiError'
import type { DocsSection } from '../lib/docs'
import { useFormat } from '../lib/format'
import { SECONDARY } from '../lib/styles'
import type { Tone } from '../lib/tones'
import { useNow } from '../lib/useNow'

const STATUS_TONE: Record<SecurityStatus, Tone> = {
  passed: 'ok',
  warning: 'surveiller',
  failed: 'panne',
  not_checked: 'veille',
}

/** Where the docs tell how to fix each check. */
const FIX: Record<SecurityCheckId, DocsSection> = {
  firewall: 'firewallCheck',
  ssh_password: 'sshSignIn',
  ssh_root: 'sshSignIn',
  exposed_ports: 'openPorts',
  security_updates: 'systemUpdates',
  reboot_required: 'systemUpdates',
  automatic_updates: 'systemUpdates',
  hub_port: 'hubPort',
  two_factor: 'twoFactor',
}

/** How exposed the server is: what its agent checked, with how to fix each point. hinoko only reports. */
export function SecurityChecklist({ server }: { server: ServerSummary }) {
  const { t } = useTranslation()
  const format = useFormat()
  const errorText = useApiError()
  const now = useNow(30_000)
  const { data: security, error } = useServerSecurity(server.id)
  const check = useCheckSecurity(server.id)
  const canCheck = server.online && !!security?.can_check
  // Reached from a server's card: the router does not scroll to the anchor of a page it loads. The margin clears the
  // sticky top bar.
  const hash = useLocation({ select: (l) => l.hash })
  const section = useRef<HTMLElement>(null)
  useEffect(() => {
    if (hash === SECURITY_ANCHOR) section.current?.scrollIntoView({ block: 'start' })
  }, [hash])

  return (
    <section ref={section} id={SECURITY_ANCHOR} className="flex scroll-mt-20 flex-col gap-4">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
        <h2 className="text-[14px] font-medium">{t('serverSecurity.title')}</h2>
        {security?.checked_at && <span className="text-[11px] text-muted">{t('serverSecurity.checkedAgo', { ago: format.ago(security.checked_at, now) })}</span>}
        <span className="flex-1" />
        {canCheck && (
          <button type="button" className={`${SECONDARY} flex items-center gap-2`} disabled={check.isPending} onClick={() => check.mutate()}>
            <RotateCw className={`size-[12px] ${check.isPending ? 'animate-spin' : ''}`} />
            {check.isPending ? t('serverSecurity.checking') : t('serverSecurity.checkNow')}
          </button>
        )}
      </div>
      <Panel>
        {!security ? (
          <p className={`px-5 py-4 ${error ? 'text-panne' : 'text-muted'}`} role={error ? 'alert' : undefined}>
            {error ? errorText(error) : t('common.loading')}
          </p>
        ) : security.checks.length === 0 ? (
          <p className="px-5 py-4 text-muted">{t(!server.online ? 'serverSecurity.noneOffline' : security.can_check ? 'serverSecurity.first' : 'serverSecurity.agentTooOld')}</p>
        ) : (
          <ul className="flex flex-col divide-y divide-line">
            {security.checks.map((c) => (
              <CheckRow key={c.id} check={c} />
            ))}
          </ul>
        )}
        {check.isError && (
          <p role="alert" className="border-t border-line px-5 py-3 text-panne">
            {errorText(check.error)}
          </p>
        )}
      </Panel>
    </section>
  )
}

function CheckRow({ check }: { check: SecurityCheck }) {
  const { t } = useTranslation()
  const { facts } = check
  const toFix = check.status === 'failed' || check.status === 'warning'
  return (
    <li className="flex flex-wrap items-start gap-x-4 gap-y-2 px-5 py-3">
      <div className="min-w-0 flex-1">
        <p className="font-medium">{t(`serverSecurity.checks.${check.id}`)}</p>
        <p className="mt-[2px] text-[12px] text-muted">{t(`serverSecurity.finding.${check.finding}`, { ...facts, count: Number(facts.count ?? 0) })}</p>
        {facts.packages && <p className="mt-[2px] truncate font-mono text-[11px] text-muted">{facts.packages}</p>}
        {check.ports.length > 0 && (
          <ul className="mt-2 flex flex-col gap-[2px] font-mono text-[11.5px]">
            {check.ports.map((p) => (
              <PortRow key={`${p.protocol}-${p.port}-${p.address}`} port={p} />
            ))}
          </ul>
        )}
        <p className="mt-[2px] text-[11px] text-muted">
          <DocsLink section={FIX[check.id]}>{toFix ? t('serverSecurity.howToFix') : undefined}</DocsLink>
        </p>
      </div>
      <StatusPill tone={STATUS_TONE[check.status]} flame>
        {t(`serverSecurity.status.${check.status}`)}
      </StatusPill>
    </li>
  )
}

/** "5432/tcp 0.0.0.0 · shop-db-1": the port, where it listens and what holds it. */
function PortRow({ port }: { port: ExposedPort }) {
  const holder = port.container ?? port.process
  return (
    <li className="flex min-w-0 gap-2">
      <span>
        {port.port}/{port.protocol}
      </span>
      <span className="truncate text-muted">
        {port.address}
        {holder && ` · ${holder}`}
      </span>
    </li>
  )
}
