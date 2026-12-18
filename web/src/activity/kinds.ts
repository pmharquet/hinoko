import { AppWindow, ArchiveRestore, Ban, BellRing, CheckCircle2, CircleAlert, Database, Download, EyeOff, FolderMinus, FolderPlus, GitBranch, Globe, KeyRound, Layers, ListPlus, Lock, LockOpen, LogIn, LogOut, Network, Pencil, Play, Plug, Power, PowerOff, Rocket, RotateCcw, RotateCw, Route, ScrollText, ServerCog, ShieldAlert, ShieldCheck, ShieldOff, Square, SquareTerminal, Trash2, UserCog, UserMinus, UserPlus, type LucideIcon } from 'lucide-react'
import type { TFunction } from 'i18next'
import { actionLabel } from '../ai/actions'
import { oomVictim } from '../alerts/kinds'
import type { ActivityEntry, ActivityKind, AiAction, AlertKind, BackupError, DismissalReason, ProxyError, SecurityCheckId } from '../api/types'
import i18n from '../i18n'
import { redirectTarget } from '../lib/domains'
import { formatBytes } from '../lib/format'
import type { Tone } from '../lib/tones'

/** How an entry of the journal looks. */
interface KindView {
  icon: LucideIcon
  tone: Tone
  /** What follows "server / project" in the entry's second line, from its `details`. */
  detail?: (entry: ActivityEntry, t: TFunction) => string | undefined
}

/** Why a backup or restore failed, from its `error`. */
const backupError = (entry: ActivityEntry, t: TFunction) => (entry.details.error ? t(`backups.error.${entry.details.error as BackupError}`) : undefined)

/** A domain's port in an entry: `port 8080`, or none. */
const port = (value: string | undefined, t: TFunction) => (value ? t('domainPort.value', { port: value }) : t('domainPort.none'))

/** Where a domain leads in an entry's details: the URL it redirects to, a container (`service:port`), else a port. */
const target = (portValue: string | undefined, container: string | undefined, redirect: string | undefined, t: TFunction) => {
  if (redirect) return t('domainTarget.redirectValue', { to: redirectTarget(redirect) })
  if (!container) return port(portValue, t)
  const colon = container.lastIndexOf(':')
  return t('domainTarget.value', { service: container.slice(0, colon), port: container.slice(colon + 1) })
}

/** Why the reverse proxy failed, from its `error` and `message`. */
const proxyError = (entry: ActivityEntry, t: TFunction) => {
  const { error, message } = entry.details
  if (message) return message
  return error ? t(`proxy.errorKind.${error as ProxyError['kind']}`) : undefined
}

/** The paths a project's sign-in gate leaves open. */
const openPaths = (entry: ActivityEntry, t: TFunction) => (entry.details.paths ? t('activity.detail.openPaths', { paths: entry.details.paths }) : undefined)

/** Project names given one per line, as a list in the UI's language. */
const projectNames = (value: string | undefined) =>
  value ? new Intl.ListFormat(i18n.resolvedLanguage ?? 'en', { style: 'long', type: 'conjunction' }).format(value.split('\n')) : undefined

/** The projects an account got and lost, from its `given` and `taken`. */
const accountProjects = (entry: ActivityEntry, t: TFunction) => {
  const given = projectNames(entry.details.given)
  const taken = projectNames(entry.details.taken)
  return [given && t('activity.detail.projectsGiven', { projects: given }), taken && t('activity.detail.projectsTaken', { projects: taken })]
}

/** The projects a new account signs in to, from its `given`. */
const newAccountProjects = (entry: ActivityEntry, t: TFunction) => {
  const given = projectNames(entry.details.given)
  return given && t('settings.members.projects', { projects: given })
}

/** What an alert was about: its title, and its domain, the security check that failed or what ran out of memory. */
const alertDetail = (entry: ActivityEntry, t: TFunction) => {
  const { alert, domain, check } = entry.details
  const about = check ? t(`serverSecurity.checks.${check as SecurityCheckId}`) : alert === 'oom_kill' ? oomVictim(entry.details, t) : domain
  return alert ? [t(`alerts.kinds.${alert as AlertKind}`), about].filter(Boolean).join(' · ') : undefined
}

const change = (entry: ActivityEntry) => {
  const { from, to } = entry.details
  return from && to ? `${from} → ${to}` : to
}

/** The app, and the account whose access to it ended. */
const appAccount = (entry: ActivityEntry) => (entry.details.username ? `${entry.details.app} · ${entry.details.username}` : entry.details.app)

/** "CVE-2024-3094 · xz-utils · nginx:1.25 · False positive · note": the finding, where, why. The project is in the subject. */
const vulnerabilityDetail = (entry: ActivityEntry, t: TFunction) => {
  const { vulnerability, package: pkg, location, image, everywhere, reason, note } = entry.details
  const where = everywhere ? t('vulnerabilities.dismissal.everywhere') : location === 'image' ? image : location === 'host' ? t('vulnerabilities.location.host') : undefined
  return [
    vulnerability,
    pkg,
    where,
    reason && t(`vulnerabilities.dismissal.${reason as DismissalReason}`),
    note,
  ]
    .filter(Boolean)
    .join(' · ')
}

/**
 * Everything the web needs to show an activity kind, in one place. The kind's
 * title is `activity.kinds.<kind>` in the message files. A new `ActivityKind`
 * fails to compile until it has its entry here.
 */
export const ACTIVITY_KINDS: Record<ActivityKind, KindView> = {
  deployment_started: { icon: Rocket, tone: 'encours', detail: (e, t) => (e.details.target ? t('activity.detail.target', { target: e.details.target }) : undefined) },
  deployment_succeeded: { icon: CheckCircle2, tone: 'ok', detail: (e, t) => (e.details.target ? t('activity.detail.target', { target: e.details.target }) : undefined) },
  deployment_failed: { icon: CircleAlert, tone: 'panne', detail: (e, t) => (e.details.target ? t('activity.detail.target', { target: e.details.target }) : undefined) },
  server_added: { icon: ServerCog, tone: 'veille' },
  server_removed: { icon: ServerCog, tone: 'attention' },
  server_online: { icon: Power, tone: 'ok' },
  server_offline: { icon: PowerOff, tone: 'panne' },
  project_added: { icon: FolderPlus, tone: 'veille', detail: (e) => e.details.path },
  project_removed: { icon: FolderMinus, tone: 'attention', detail: (e) => e.details.path },
  project_renamed: { icon: Pencil, tone: 'veille', detail: change },
  project_version_changed: { icon: GitBranch, tone: 'encours', detail: change },
  domain_down: { icon: Globe, tone: 'panne', detail: (e) => e.details.domain },
  domain_up: { icon: Globe, tone: 'ok', detail: (e) => e.details.domain },
  domain_cert_expiring: { icon: ShieldAlert, tone: 'attention', detail: (e) => e.details.domain },
  domain_added: {
    icon: Globe,
    tone: 'veille',
    detail: (e, t) =>
      e.details.port || e.details.container || e.details.redirect
        ? `${e.details.domain} · ${target(e.details.port, e.details.container, e.details.redirect, t)}`
        : e.details.domain,
  },
  domain_removed: { icon: Globe, tone: 'attention', detail: (e) => e.details.domain },
  domain_port_changed: {
    icon: Plug,
    tone: 'veille',
    detail: (e, t) =>
      t('activity.detail.portChange', {
        domain: e.details.domain,
        from: target(e.details.from, e.details.from_container, e.details.from_redirect, t),
        to: target(e.details.to, e.details.to_container, e.details.to_redirect, t),
      }),
  },
  domain_headers_changed: {
    icon: ListPlus,
    tone: 'veille',
    detail: (e, t) => `${e.details.domain} · ${e.details.headers ? e.details.headers.split(',').join(', ') : t('activity.detail.noHeaders')}`,
  },
  domain_sticky_changed: {
    icon: Layers,
    tone: 'veille',
    detail: (e, t) => `${e.details.domain} · ${t(e.details.sticky === 'true' ? 'activity.detail.stickyOn' : 'activity.detail.stickyOff')}`,
  },
  domain_limits_changed: {
    icon: ShieldCheck,
    tone: 'veille',
    detail: (e, t) =>
      [
        e.details.domain,
        e.details.addresses ?? t('activity.detail.anyAddress'),
        e.details.max_request_mb ? t('domainLimits.chipSize', { mb: e.details.max_request_mb }) : t('activity.detail.noSizeLimit'),
      ].join(' · '),
  },
  session_revoked: { icon: LogOut, tone: 'attention', detail: (e) => (e.details.device ? `${e.details.username} · ${e.details.device}` : e.details.username) },
  sign_ins_throttled: { icon: ShieldAlert, tone: 'panne', detail: (e) => e.details.client },
  two_factor_enabled: { icon: ShieldCheck, tone: 'ok' },
  two_factor_disabled: { icon: ShieldOff, tone: 'attention' },
  two_factor_reset: { icon: ShieldOff, tone: 'attention', detail: (e) => e.details.username },
  recovery_codes_regenerated: { icon: KeyRound, tone: 'veille' },
  recovery_code_used: { icon: KeyRound, tone: 'attention', detail: (e, t) => t('activity.detail.recoveryLeft', { count: Number(e.details.remaining) || 0 }) },
  two_factor_requirement_changed: {
    icon: ShieldCheck,
    tone: 'veille',
    detail: (e, t) => (e.details.required === 'true' ? t('activity.detail.twoFactorRequired') : t('activity.detail.twoFactorOptional')),
  },
  // `given`: the projects a member signs in to.
  member_added: { icon: UserPlus, tone: 'veille', detail: (e, t) => [e.details.username, newAccountProjects(e, t)].filter(Boolean).join(' · ') },
  member_removed: { icon: UserMinus, tone: 'attention', detail: (e) => e.details.username },
  // `role`: what the account is now; `given`, `taken`: the projects it got and lost.
  member_access_changed: {
    icon: UserCog,
    tone: 'attention',
    detail: (e, t) => {
      const { username, role } = e.details
      const roleName = role === 'admin' || role === 'member' ? t(`settings.members.roles.${role}`) : undefined
      return [username, roleName, ...accountProjects(e, t)].filter(Boolean).join(' · ')
    },
  },
  workspace_renamed: { icon: Pencil, tone: 'veille', detail: change },
  project_track_changed: {
    icon: Route,
    tone: 'veille',
    detail: (e, t) => {
      const { track } = e.details
      return track === 'branch' ? t('activity.detail.trackBranch') : track ? t('activity.detail.trackRelease', { pattern: track }) : undefined
    },
  },
  // The query run, in a container or a SQLite file.
  database_queried: { icon: Database, tone: 'veille', detail: (e) => e.details.query },
  // An AI workspace: its name, and what a commit holds or where a push went.
  ai_workspace_created: { icon: FolderPlus, tone: 'ok', detail: (e) => e.details.name },
  ai_workspace_started: { icon: Play, tone: 'ok', detail: (e) => e.details.name },
  ai_workspace_stopped: { icon: Square, tone: 'veille', detail: (e) => e.details.name },
  ai_workspace_removed: { icon: Trash2, tone: 'attention', detail: (e) => e.details.name },
  ai_workspace_committed: { icon: GitBranch, tone: 'ok', detail: (e) => e.details.summary ?? e.details.name },
  ai_workspace_pushed: { icon: GitBranch, tone: 'ok', detail: (e) => e.details.branch },
  ai_preset_added: { icon: ListPlus, tone: 'veille', detail: (e) => e.details.preset },
  ai_preset_changed: { icon: Pencil, tone: 'veille', detail: (e) => e.details.preset },
  ai_preset_deleted: { icon: Trash2, tone: 'veille', detail: (e) => e.details.preset },
  // What an AI analysis proposed, applied by an administrator.
  ai_action_applied: {
    icon: Play,
    tone: 'encours',
    detail: (e, t) => (e.details.action ? actionLabel({ action: e.details.action as AiAction, target: e.details.target ?? null }, t) : undefined),
  },
  // The variable or push credential, never its value.
  ai_credential_changed: { icon: KeyRound, tone: 'attention', detail: (e) => e.details.variable ?? e.details.credential },
  // In a container: its name.
  terminal_opened: { icon: SquareTerminal, tone: 'attention', detail: (e) => e.details.container },
  container_started: { icon: Play, tone: 'ok', detail: (e) => e.details.container },
  container_stopped: { icon: Square, tone: 'veille', detail: (e) => e.details.container },
  container_restarted: { icon: RotateCw, tone: 'encours', detail: (e) => e.details.container },
  // Several restarts in one entry when the container keeps restarting (the hub writes one an hour at most).
  container_auto_restarted: {
    icon: RotateCw,
    tone: 'attention',
    detail: (e, t) => {
      const count = Number(e.details.count) || 1
      return [e.details.container, count > 1 ? t('activity.detail.restarts', { count }) : undefined].filter(Boolean).join(' · ')
    },
  },
  container_deleted: { icon: Trash2, tone: 'attention', detail: (e) => e.details.container },
  images_pruned: {
    icon: Layers,
    tone: 'veille',
    detail: (e, t) => (e.details.size ? t('activity.detail.freed', { size: formatBytes(Number(e.details.size), i18n.resolvedLanguage ?? 'en') }) : undefined),
  },
  backup_succeeded: {
    icon: Database,
    tone: 'ok',
    detail: (e) => (e.details.size ? formatBytes(Number(e.details.size), i18n.resolvedLanguage ?? 'en') : undefined),
  },
  backup_failed: { icon: CircleAlert, tone: 'panne', detail: backupError },
  backup_restored: { icon: ArchiveRestore, tone: 'ok' },
  backup_restore_failed: { icon: CircleAlert, tone: 'panne', detail: backupError },
  hub_backup_succeeded: {
    icon: Database,
    tone: 'ok',
    detail: (e) => (e.details.size ? formatBytes(Number(e.details.size), i18n.resolvedLanguage ?? 'en') : undefined),
  },
  hub_backup_failed: { icon: CircleAlert, tone: 'panne', detail: backupError },
  // A dump of the hub database, or else the project's archive (the project is in the entry).
  backup_downloaded: { icon: Download, tone: 'attention', detail: (e, t) => (e.details.hub ? t('hubBackups.title') : undefined) },
  proxy_enabled: { icon: Network, tone: 'ok' },
  proxy_disabled: { icon: Network, tone: 'veille' },
  proxy_access_log_enabled: { icon: ScrollText, tone: 'ok' },
  proxy_access_log_disabled: { icon: ScrollText, tone: 'veille' },
  proxy_failed: { icon: CircleAlert, tone: 'panne', detail: proxyError },
  app_added: { icon: AppWindow, tone: 'veille', detail: (e) => e.details.app },
  app_removed: { icon: AppWindow, tone: 'attention', detail: (e) => e.details.app },
  app_enabled: { icon: AppWindow, tone: 'ok', detail: (e) => e.details.app },
  app_disabled: { icon: AppWindow, tone: 'veille', detail: (e) => e.details.app },
  app_secret_rotated: { icon: KeyRound, tone: 'attention', detail: (e) => e.details.app },
  app_signed_in: { icon: LogIn, tone: 'ok', detail: (e) => e.details.app },
  app_access_revoked: { icon: LogOut, tone: 'attention', detail: appAccount },
  app_token_reused: { icon: ShieldAlert, tone: 'panne', detail: appAccount },
  gate_enabled: { icon: Lock, tone: 'ok', detail: openPaths },
  gate_disabled: { icon: LockOpen, tone: 'veille' },
  gate_open_paths_changed: { icon: Lock, tone: 'veille', detail: (e, t) => openPaths(e, t) ?? t('activity.detail.noOpenPath') },
  gate_token_created: { icon: KeyRound, tone: 'veille', detail: (e) => e.details.token },
  gate_token_revoked: { icon: KeyRound, tone: 'attention', detail: (e) => e.details.token },
  mcp_token_created: { icon: KeyRound, tone: 'veille', detail: (e) => e.details.token },
  mcp_token_revoked: { icon: KeyRound, tone: 'attention', detail: (e) => e.details.token },
  alert_opened: { icon: BellRing, tone: 'attention', detail: alertDetail },
  alert_resolved: { icon: CheckCircle2, tone: 'ok', detail: alertDetail },
  tunnel_zones_changed: { icon: ShieldCheck, tone: 'attention', detail: (e, t) => e.details.zones ?? t('activity.detail.noZone') },
  address_banned: {
    icon: Ban,
    tone: 'attention',
    detail: (e, t) => [e.details.address, e.details.automatic && t('activity.detail.automaticBan', { count: Number(e.details.attempts) })].filter(Boolean).join(' · '),
  },
  address_unbanned: { icon: ShieldOff, tone: 'veille', detail: (e) => e.details.address },
  ban_allowlist_changed: {
    icon: ShieldCheck,
    tone: 'attention',
    detail: (e, t) =>
      [e.details.entries ?? t('activity.detail.noAddress'), e.details.lifted && t('activity.detail.bansLifted', { addresses: e.details.lifted })]
        .filter(Boolean)
        .join(' · '),
  },
  vulnerability_dismissed: { icon: EyeOff, tone: 'veille', detail: vulnerabilityDetail },
  vulnerability_reopened: { icon: RotateCcw, tone: 'attention', detail: vulnerabilityDetail },
}

/** Kinds in the order the filter lists them. */
export const ACTIVITY_KIND_LIST = Object.keys(ACTIVITY_KINDS) as ActivityKind[]

/** Where the entry happened: "server / project". */
export const subject = (entry: ActivityEntry) => [entry.server, entry.project].filter(Boolean).join(' / ')

