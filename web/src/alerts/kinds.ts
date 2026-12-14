import { CircleAlert, DatabaseBackup, Globe, HardDrive, PowerOff, ShieldAlert, ShieldX, type LucideIcon } from 'lucide-react'
import type { TFunction } from 'i18next'
import type { Alert, AlertKind, SecurityCheckId } from '../api/types'
import type { useFormat } from '../lib/format'

type Format = ReturnType<typeof useFormat>

/** How an alert looks. */
interface KindView {
  icon: LucideIcon
  /** What follows "server / project · domain" in the alert's second line, from its `details`. */
  detail?: (alert: Alert, t: TFunction, format: Format, now: number) => string | undefined
}

/**
 * Everything the web needs to show an alert kind, in one place. The kind's
 * title is `alerts.kinds.<kind>` in the message files. A new `AlertKind`
 * fails to compile until it has its entry here.
 */
export const ALERT_KINDS: Record<AlertKind, KindView> = {
  server_offline: {
    icon: PowerOff,
    detail: (a, t, format, now) => (a.details.last_seen ? t('alerts.detail.lastSeen', { ago: format.ago(a.details.last_seen, now) }) : undefined),
  },
  disk_full: {
    icon: HardDrive,
    detail: (a, t, format) => (a.details.percent ? t('alerts.detail.diskUsed', { percent: format.percent(Number(a.details.percent)) }) : undefined),
  },
  domain_down: { icon: Globe },
  cert_expiring: {
    icon: ShieldAlert,
    detail: (a, t, format) => (a.details.expires_at ? t('alerts.detail.expires', { date: format.date(a.details.expires_at) }) : undefined),
  },
  deployment_failed: { icon: CircleAlert },
  backup_stale: {
    icon: DatabaseBackup,
    detail: (a, t, format, now) =>
      a.details.last_success ? t('alerts.detail.lastBackup', { ago: format.ago(a.details.last_success, now) }) : t('alerts.detail.neverBackedUp'),
  },
  security_check_failed: {
    icon: ShieldX,
    detail: (a, t) => (a.details.check ? t(`serverSecurity.checks.${a.details.check as SecurityCheckId}`) : undefined),
  },
}

/** Where the alert is: "server / project · domain". */
export const alertSubject = (alert: Alert) =>
  [[alert.server, alert.project].filter(Boolean).join(' / '), alert.domain].filter(Boolean).join(' · ')
