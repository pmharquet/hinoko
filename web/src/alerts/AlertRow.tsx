import { Link } from '@tanstack/react-router'
import { useTranslation } from 'react-i18next'
import type { Alert, AlertSeverity } from '../api/types'
import { serverAnchor } from '../api/vulnerabilities'
import { useFormat } from '../lib/format'
import { ALERT_KINDS, INVESTIGATED, alertSubject } from './kinds'

const SEVERITY_ICON: Record<AlertSeverity, string> = {
  critical: 'bg-panne/12 text-panne',
  warning: 'bg-attention/12 text-attention',
  info: 'bg-veille/12 text-veille',
}

/** The alert's title: a link to its own page when it has a context, else to the page of what it is about when there is one. */
function Title({ alert, onNavigate }: { alert: Alert; onNavigate?: () => void }) {
  const { t } = useTranslation()
  const title = t(`alerts.kinds.${alert.kind}`)
  const className = 'truncate font-medium hover:text-braise'
  if (INVESTIGATED.has(alert.kind))
    return (
      <Link to="/alertes/$alertId" params={{ alertId: alert.id }} onClick={onNavigate} className={className}>
        {title}
      </Link>
    )
  // Scan now is on the server's section of the Vulnerabilities page.
  if (alert.kind === 'scan_overdue' && alert.server_id)
    return (
      <Link to="/vulnerabilites" hash={serverAnchor(alert.server_id)} onClick={onNavigate} className={className}>
        {title}
      </Link>
    )
  if (alert.project_id)
    return (
      <Link to="/projets/$projectId" params={{ projectId: alert.project_id }} onClick={onNavigate} className={className}>
        {title}
      </Link>
    )
  if (alert.server_id)
    return (
      <Link to="/serveurs/$serverId" params={{ serverId: alert.server_id }} onClick={onNavigate} className={className}>
        {title}
      </Link>
    )
  return <span className="truncate font-medium">{title}</span>
}

/** One open alert: severity icon, title, "server / project · domain · detail", and since when. */
export function AlertRow({ alert, now, onNavigate }: { alert: Alert; now: number; onNavigate?: () => void }) {
  const { t } = useTranslation()
  const format = useFormat()
  const { icon: Icon, detail } = ALERT_KINDS[alert.kind]
  const line = [alertSubject(alert), detail?.(alert, t, format, now)].filter(Boolean).join(' · ')
  return (
    <li className="flex items-start gap-3">
      <span className={`mt-[1px] grid size-7 shrink-0 place-items-center rounded-md ${SEVERITY_ICON[alert.severity]}`}>
        <Icon className="size-[14px]" strokeWidth={1.75} aria-hidden />
        <span className="sr-only">{t(`alerts.severity.${alert.severity}`)}</span>
      </span>
      <div className="flex min-w-0 flex-1 flex-col">
        <Title alert={alert} onNavigate={onNavigate} />
        {line && <p className="truncate text-[11px] text-muted">{line}</p>}
      </div>
      <time dateTime={alert.opened_at} title={format.dateTime(alert.opened_at)} className="shrink-0 pt-[2px] text-[11px] whitespace-nowrap text-muted">
        {format.ago(alert.opened_at, now)}
      </time>
    </li>
  )
}
