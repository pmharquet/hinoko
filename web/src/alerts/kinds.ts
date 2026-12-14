import { CircleAlert, Cpu, DatabaseBackup, Globe, HardDrive, MemoryStick, PowerOff, ServerCrash, ShieldAlert, ShieldX, TrendingUp, type LucideIcon } from 'lucide-react'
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
  disk_filling: {
    icon: TrendingUp,
    detail: (a, t) => (a.details.days ? t('alerts.detail.fullIn', { count: Number(a.details.days) }) : undefined),
  },
  oom_kill: {
    icon: MemoryStick,
    detail: (a, t) => {
      const count = Number(a.details.count ?? 1)
      return [oomVictim(a.details, t), count > 1 ? t('alerts.detail.kills', { count }) : undefined].filter(Boolean).join(' · ') || undefined
    },
  },
  cpu_steal: {
    icon: Cpu,
    detail: (a, t, format) => (a.details.percent ? t('alerts.detail.stolen', { percent: format.percent(Number(a.details.percent)) }) : undefined),
  },
  domain_errors: {
    icon: ServerCrash,
    detail: (a, t, format) => (a.details.percent ? t('alerts.detail.serverErrors', { percent: format.percent(Number(a.details.percent), 1) }) : undefined),
  },
}

/** "python3 in shop-web-1": what an out-of-memory kill took, as far as its agent knows. */
export const oomVictim = (details: { process?: string; container?: string }, t: TFunction) => {
  const { process, container } = details
  return process && container ? t('alerts.detail.processIn', { process, container }) : (process ?? container)
}

/** Where the alert is: "server / project · domain". */
export const alertSubject = (alert: Alert) =>
  [[alert.server, alert.project].filter(Boolean).join(' / '), alert.domain].filter(Boolean).join(' · ')
