import { Link, useLocation } from '@tanstack/react-router'
import { Box, Download, EyeOff, FolderClosed, RotateCw, Server, Undo2 } from 'lucide-react'
import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useServers } from '../api/hub'
import { useProjects } from '../api/projects'
import { useSettings } from '../api/settings'
import type { LocationVulnerabilities, ProjectSummary, ServerSummary, ServerVulnerabilities, VulnFeedStatus, Vulnerability, VulnSeverity } from '../api/types'
import { serverAnchor, useReopenVulnerability, useScanVulnerabilities, useSetScanReminder, useVulnerabilities } from '../api/vulnerabilities'
import { Dialog } from '../components/Dialog'
import { DocsLink } from '../components/DocsLink'
import { Dropdown } from '../components/Dropdown'
import { HubError } from '../components/HubError'
import { Panel } from '../components/Panel'
import { Rise } from '../components/Rise'
import { StatusPill, type Tone } from '../components/StatusPill'
import { useApiError } from '../lib/apiError'
import { useFormat } from '../lib/format'
import { CHIP, CONFIRM, ICON_BUTTON, SECONDARY } from '../lib/styles'
import { useNow } from '../lib/useNow'
import { DismissDialog } from '../vulnerabilities/DismissDialog'
import { downloadJson, vulnerabilityExport } from '../vulnerabilities/export'
import { advisoryUrl, ALL, type Filters, filtersVulnerabilities, NO_FILTER, placeKey, placeName, selectLocations } from '../vulnerabilities/filters'

const SEVERITY_TONE: Record<VulnSeverity, Tone> = {
  critical: 'panne',
  high: 'attention',
  medium: 'surveiller',
  low: 'veille',
  unknown: 'veille',
}

const LOCATION_ICON = { host: Server, image: Box, project: FolderClosed }

/** The names of the software endoflife.date follows, as the agent reports them. */
const PRODUCTS: Record<string, string> = {
  almalinux: 'AlmaLinux',
  'alpine-linux': 'Alpine Linux',
  'amazon-linux': 'Amazon Linux',
  'apache-http-server': 'Apache HTTP Server',
  centos: 'CentOS',
  debian: 'Debian',
  fedora: 'Fedora',
  go: 'Go',
  mariadb: 'MariaDB',
  mongodb: 'MongoDB',
  mysql: 'MySQL',
  nginx: 'nginx',
  nodejs: 'Node.js',
  'oracle-linux': 'Oracle Linux',
  php: 'PHP',
  postgresql: 'PostgreSQL',
  python: 'Python',
  redis: 'Redis',
  rhel: 'Red Hat Enterprise Linux',
  'rocky-linux': 'Rocky Linux',
  ruby: 'Ruby',
  ubuntu: 'Ubuntu',
}

/** Rows shown at first in a location, then per "Show more". */
const FIRST_ROWS = 20
const MORE_ROWS = 100

/** The vulnerabilities of every server's packages, images and projects, from each one's last scan. */
export function VulnerabilitiesPage() {
  const { t } = useTranslation()
  const { data, isError, isFetching, refetch } = useVulnerabilities()
  const { data: servers = [] } = useServers()
  const { data: projects = [] } = useProjects()
  const { data: settings } = useSettings()
  const { hash } = useLocation()
  const [filters, setFilters] = useState<Filters>(NO_FILTER)
  const set = (change: Partial<Filters>) => setFilters((f) => ({ ...f, ...change }))

  // A link to a server's section scrolls to it once the page shows it.
  const loaded = !!data
  useEffect(() => {
    if (loaded && hash) document.getElementById(hash)?.scrollIntoView({ block: 'start' })
  }, [loaded, hash])

  if (isError && !data) return <HubError onRetry={() => void refetch()} retrying={isFetching} />

  const scanned = data?.servers.some((s) => s.scanned_at) ?? false
  // A server can be scanned: its scanner runs, or its agent runs one-off scans.
  const scannerRuns = data?.servers.some((s) => s.scanner?.available || s.one_off) ?? false
  const found = data?.servers.flatMap((s) => s.locations).flatMap((l) => l.vulnerabilities) ?? []
  const exploited = found.filter((v) => v.exploited_since && !v.dismissal).length
  const dismissed = found.filter((v) => v.dismissal).length
  const projectChoices = projects.filter((p) => filters.server === ALL || p.server_id === filters.server)
  const shown = data?.servers.filter((s) => filters.server === ALL || s.server_id === filters.server) ?? []

  return (
    <div className="flex flex-col gap-6 px-4 pt-7 pb-10 sm:px-6 lg:px-9 lg:pt-9">
      <Rise index={0} className="flex flex-wrap items-center gap-3">
        <h1 className="text-[26px] leading-[1.3] font-semibold">{t('nav.vulnerabilities')}</h1>
        {exploited > 0 && <span className="text-panne">{t('vulnerabilities.exploitedCount', { count: exploited })}</span>}
      </Rise>
      {!data ? (
        <p className="text-muted">{t('common.loading')}</p>
      ) : !scanned && !scannerRuns ? (
        <Rise index={1}>
          <Panel className="flex flex-col gap-2 px-5 py-4">
            <h2 className="font-medium">{t('vulnerabilities.off.title')}</h2>
            <p className="text-muted">{t('vulnerabilities.off.what')}</p>
            <p className="text-muted">
              {t('vulnerabilities.off.how')} <DocsLink section="vulnerabilities">{t('vulnerabilities.turnOn')}</DocsLink>
            </p>
          </Panel>
        </Rise>
      ) : (
        <>
          <Rise index={1} className="flex flex-wrap items-center gap-2">
            <Dropdown
              value={filters.severity}
              onChange={(severity) => set({ severity })}
              label={t('vulnerabilities.filters.severity')}
              options={[
                { value: ALL, label: t('vulnerabilities.filters.allSeverities') },
                ...(['critical', 'high', 'medium', 'low'] as const).map((s) => ({ value: s, label: t(`vulnerabilities.filters.atLeast.${s}`) })),
              ]}
            />
            <Dropdown
              value={filters.location}
              onChange={(location) => set({ location, project: location === 'project' || location === ALL ? filters.project : ALL })}
              label={t('vulnerabilities.filters.location')}
              options={[
                { value: ALL, label: t('vulnerabilities.filters.allLocations') },
                ...(['host', 'image', 'project'] as const).map((k) => ({ value: k, label: t(`vulnerabilities.filters.locations.${k}`) })),
              ]}
            />
            <Dropdown
              value={filters.server}
              onChange={(server) => set({ server, project: ALL })}
              label={t('vulnerabilities.filters.server')}
              options={[{ value: ALL, label: t('vulnerabilities.filters.allServers') }, ...servers.map((s) => ({ value: s.id, label: s.name }))]}
            />
            <Dropdown
              value={filters.project}
              onChange={(project) => set({ project, location: project === ALL ? filters.location : 'project' })}
              label={t('vulnerabilities.filters.project')}
              options={[{ value: ALL, label: t('vulnerabilities.filters.allProjects') }, ...projectChoices.map((p) => ({ value: p.id, label: p.name }))]}
            />
            <button type="button" className={CHIP} aria-pressed={filters.exploited} onClick={() => set({ exploited: !filters.exploited })}>
              {t('vulnerabilities.filters.exploited')}
            </button>
            <button type="button" className={CHIP} aria-pressed={filters.fixable} onClick={() => set({ fixable: !filters.fixable })}>
              {t('vulnerabilities.filters.fixable')}
            </button>
            {dismissed > 0 && (
              <button type="button" className={CHIP} aria-pressed={filters.dismissed} onClick={() => set({ dismissed: !filters.dismissed })}>
                {t('vulnerabilities.filters.dismissed', { count: dismissed })}
              </button>
            )}
            {scanned && (
              <button
                type="button"
                className={`${SECONDARY} ml-auto flex items-center gap-2`}
                title={t('vulnerabilities.export.hint')}
                onClick={() => downloadJson(vulnerabilityExport(data, filters, servers, projects))}
              >
                <Download className="size-[12px]" aria-hidden />
                {t('vulnerabilities.export.action')}
              </button>
            )}
          </Rise>
          {shown.map((s, i) => (
            <Rise key={s.server_id} index={i + 2}>
              <ServerSection
                vulns={s}
                server={servers.find((x) => x.id === s.server_id)}
                projects={projects}
                filters={filters}
                reminderDays={settings?.alerts.scan_overdue_days ?? null}
              />
            </Rise>
          ))}
          <Feeds feeds={data.feeds} />
        </>
      )}
    </div>
  )
}

function ServerSection({
  vulns,
  server,
  projects,
  filters,
  reminderDays,
}: {
  vulns: ServerVulnerabilities
  server: ServerSummary | undefined
  projects: ProjectSummary[]
  filters: Filters
  /** The days of the **Scan overdue** alert; none while it is off for the workspace. */
  reminderDays: number | null
}) {
  const { t } = useTranslation()
  const format = useFormat()
  const now = useNow(30_000)
  const errorText = useApiError()
  const scan = useScanVulnerabilities()
  const [confirming, setConfirming] = useState(false)
  const scanning = vulns.scanner?.scanning ?? false
  const scannerRuns = !!vulns.scanner?.available
  const canScan = vulns.supported && (scannerRuns || vulns.one_off)
  const vulnFilter = filtersVulnerabilities(filters)
  const locations = selectLocations(vulns, filters, projects)

  // A filter on one project shows only the server that runs it.
  if (filters.project !== ALL && locations.length === 0) return null

  const notice = !server?.online
    ? null
    : !vulns.supported
      ? t('vulnerabilities.server.agentTooOld')
      : !scannerRuns
        ? t(vulns.one_off ? 'vulnerabilities.server.noScannerOneOff' : 'vulnerabilities.server.noScanner')
        : null

  return (
    <section id={serverAnchor(vulns.server_id)} className="flex scroll-mt-6 flex-col gap-3">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
        <div className="flex min-w-0 flex-1 flex-col">
          {server ? (
            <Link to="/serveurs/$serverId" params={{ serverId: server.id }} className="truncate font-medium hover:text-braise">
              {server.name}
            </Link>
          ) : null}
          {/* The button says a scan runs: this line keeps the last one. */}
          <span className="text-[11.5px] text-muted">
            {vulns.scanned_at
              ? [t('vulnerabilities.server.scannedAgo', { ago: format.ago(vulns.scanned_at, now) }), vulns.scanner_version && `Trivy ${vulns.scanner_version}`]
                  .filter(Boolean)
                  .join(' · ')
              : t('vulnerabilities.server.never')}
          </span>
        </div>
        {reminderDays !== null && <ReminderToggle vulns={vulns} days={reminderDays} />}
        {canScan && (
          <button
            type="button"
            className={`${SECONDARY} flex items-center gap-2`}
            disabled={scanning || scan.isPending}
            onClick={() => (scannerRuns ? scan.mutate({ serverId: vulns.server_id }) : setConfirming(true))}
          >
            <RotateCw className={`size-[12px] ${scanning || scan.isPending ? 'animate-spin' : ''}`} />
            {scanning ? t('vulnerabilities.server.scanning') : t('vulnerabilities.server.scanNow')}
          </button>
        )}
      </div>
      {confirming && (
        <OneOffDialog
          name={server?.name ?? ''}
          pending={scan.isPending}
          onClose={() => setConfirming(false)}
          onScan={() => scan.mutate({ serverId: vulns.server_id, oneOff: true }, { onSettled: () => setConfirming(false) })}
        />
      )}
      {notice && (
        <p className="text-[12px] text-muted">
          {notice} {!vulns.scanner?.available && vulns.supported && <DocsLink section="vulnerabilities">{t('vulnerabilities.turnOn')}</DocsLink>}
        </p>
      )}
      {scan.isError && (
        <p role="alert" className="text-[12px] text-panne">
          {errorText(scan.error)}
        </p>
      )}
      {locations.length === 0 ? (
        vulns.scanned_at && <Panel className="px-5 py-4 text-muted">{t(vulnFilter ? 'vulnerabilities.noneFiltered' : 'vulnerabilities.none')}</Panel>
      ) : (
        locations.map(({ location, shown }) => (
          <LocationPanel
            key={placeKey(location.location)}
            serverId={vulns.server_id}
            serverName={server?.name ?? ''}
            location={location}
            shown={shown}
            filtered={vulnFilter}
            projects={projects}
          />
        ))
      )}
    </section>
  )
}

/** The switch of the **Scan overdue** alert for one server. */
function ReminderToggle({ vulns, days }: { vulns: ServerVulnerabilities; days: number }) {
  const { t } = useTranslation()
  const errorText = useApiError()
  const set = useSetScanReminder(vulns.server_id)
  return (
    <div className="flex flex-col items-end gap-1">
      <label className="flex items-center gap-2 text-[11.5px]">
        <input type="checkbox" className="accent-braise" checked={vulns.reminder} disabled={set.isPending} onChange={(e) => set.mutate(e.target.checked)} />
        {t('vulnerabilities.server.reminder', { count: days })}
      </label>
      {set.isError && (
        <p role="alert" className="text-[11.5px] text-panne">
          {errorText(set.error)}
        </p>
      )}
    </div>
  )
}

/** Confirms a one-off scan, in a temporary scanner, on a server without one. */
function OneOffDialog({ name, pending, onClose, onScan }: { name: string; pending: boolean; onClose: () => void; onScan: () => void }) {
  const { t } = useTranslation()
  return (
    <Dialog
      title={t('vulnerabilities.oneOff.title', { name })}
      onClose={onClose}
      footer={
        <>
          <button type="button" className={SECONDARY} onClick={onClose}>
            {t('common.cancel')}
          </button>
          <button type="button" className={CONFIRM} disabled={pending} onClick={onScan}>
            {t('vulnerabilities.server.scanNow')}
          </button>
        </>
      }
    >
      <div className="flex flex-col gap-2 text-[12px] text-muted">
        <p>{t('vulnerabilities.oneOff.body')}</p>
        <p>
          {t('vulnerabilities.oneOff.hint')} <DocsLink section="vulnerabilityOneOff" />
        </p>
      </div>
    </Dialog>
  )
}

function LocationPanel({
  serverId,
  serverName,
  location,
  shown,
  filtered,
  projects,
}: {
  serverId: string
  serverName: string
  location: LocationVulnerabilities
  shown: Vulnerability[]
  filtered: boolean
  projects: ProjectSummary[]
}) {
  const { t } = useTranslation()
  const format = useFormat()
  const [limit, setLimit] = useState(FIRST_ROWS)
  const { kind } = location.location
  const Icon = LOCATION_ICON[kind]
  // A location that failed keeps what the scan before found there, if any.
  const kept = location.packages > 0 || location.vulnerabilities.length > 0
  const name =
    location.location.kind === 'project' ? (
      projects.some((p) => p.id === (location.location as { project_id: string }).project_id) ? (
        <Link to="/projets/$projectId" params={{ projectId: location.location.project_id }} className="hover:text-braise">
          {placeName(location.location, projects)}
        </Link>
      ) : (
        t('vulnerabilities.location.removedProject')
      )
    ) : location.location.kind === 'image' ? (
      <span className="font-mono">{location.location.image}</span>
    ) : (
      t('vulnerabilities.location.host')
    )
  // How the dismiss dialog names this location: "System packages on web".
  const where = t('vulnerabilities.dismiss.where', {
    location: location.location.kind === 'host' ? t('vulnerabilities.location.host') : placeName(location.location, projects) || t('vulnerabilities.location.removedProject'),
    server: serverName,
  })
  // Every one left out is dismissed, and no other filter is on.
  const allDismissed = !filtered && location.vulnerabilities.length > 0 && location.vulnerabilities.every((v) => v.dismissal)
  const meta = [
    kind === 'host' ? location.os : null,
    t('vulnerabilities.location.packages', { count: location.packages }),
    location.containers.length > 0 ? t('vulnerabilities.location.usedBy', { containers: format.list(location.containers) }) : null,
    location.files.length > 0 ? format.list(location.files) : null,
  ].filter(Boolean)

  return (
    <Panel>
      <div className="flex flex-wrap items-start gap-x-3 gap-y-1 px-5 py-3">
        <Icon className="mt-[3px] size-[14px] shrink-0 text-muted" strokeWidth={1.75} aria-hidden />
        <div className="flex min-w-0 flex-1 flex-col">
          <p className="truncate font-medium">{name}</p>
          <p className="text-[11.5px] text-muted">{meta.join(' · ')}</p>
          {location.end_of_life.map((e) => (
            <p key={`${e.product}-${e.version}`} className="text-[12px] text-attention">
              {e.ended_on
                ? t('vulnerabilities.location.endOfLifeSince', { software: `${PRODUCTS[e.product] ?? e.product} ${e.version}`, date: format.date(e.ended_on) })
                : t('vulnerabilities.location.endOfLife', { software: `${PRODUCTS[e.product] ?? e.product} ${e.version}` })}
            </p>
          ))}
          {location.vulnerabilities.length > 0 && <p className="text-[11.5px] text-muted">{t(`vulnerabilities.fix.${kind}`)}</p>}
        </div>
      </div>
      {location.error && (
        <div role="alert" className="border-t border-line px-5 py-3 text-[12px] text-panne">
          <p>{t(kept ? 'vulnerabilities.location.failedKept' : 'vulnerabilities.location.failed')}</p>
          <details className="mt-1 text-muted">
            <summary className="cursor-pointer">{t('vulnerabilities.location.details')}</summary>
            <p className="mt-1 font-mono text-[11px] break-words whitespace-pre-wrap">{location.error}</p>
          </details>
        </div>
      )}
      {shown.length > 0 ? (
        <ul className="flex flex-col divide-y divide-line border-t border-line">
          {shown.slice(0, limit).map((v) => (
            <VulnerabilityRow key={`${v.id}-${v.package}-${v.installed}-${v.file ?? ''}`} vulnerability={v} serverId={serverId} location={location} where={where} />
          ))}
          {shown.length > limit && (
            <li className="px-5 py-3">
              <button type="button" className={SECONDARY} onClick={() => setLimit((n) => n + MORE_ROWS)}>
                {t('vulnerabilities.showMore', { count: Math.min(MORE_ROWS, shown.length - limit) })}
              </button>
            </li>
          )}
        </ul>
      ) : (
        !location.error && (
          <p className="border-t border-line px-5 py-3 text-[12px] text-muted">
            {t(
              allDismissed
                ? 'vulnerabilities.allDismissed'
                : location.vulnerabilities.length > 0
                  ? 'vulnerabilities.noneFiltered'
                  : 'vulnerabilities.none',
            )}
          </p>
        )
      )}
    </Panel>
  )
}

function VulnerabilityRow({
  vulnerability: v,
  serverId,
  location,
  where,
}: {
  vulnerability: Vulnerability
  serverId: string
  location: LocationVulnerabilities
  where: string
}) {
  const { t } = useTranslation()
  const format = useFormat()
  const errorText = useApiError()
  const reopen = useReopenVulnerability()
  const [dismissing, setDismissing] = useState(false)
  const d = v.dismissal
  return (
    <li className="flex flex-wrap items-start gap-x-4 gap-y-1 px-5 py-3">
      <div className={`min-w-0 flex-1 ${d ? 'opacity-60' : ''}`}>
        <p className="flex flex-wrap items-center gap-2">
          <a href={advisoryUrl(v.id)} target="_blank" rel="noreferrer noopener" className="font-mono text-[12.5px] font-medium hover:text-braise">
            {v.id}
          </a>
          <StatusPill tone={SEVERITY_TONE[v.severity]} flame>{t(`vulnerabilities.severity.${v.severity}`)}</StatusPill>
          {v.exploited_since && (
            <span title={t('vulnerabilities.exploitedSince', { date: format.date(v.exploited_since) })}>
              <StatusPill tone="panne" flame>{t('vulnerabilities.exploited')}</StatusPill>
            </span>
          )}
          {d && <StatusPill tone="veille" flame>{t(`vulnerabilities.dismissal.${d.reason}`)}</StatusPill>}
        </p>
        {v.title && <p className="mt-[2px] truncate text-[12px] text-muted">{v.title}</p>}
        <p className="mt-[2px] font-mono text-[11.5px] break-all text-muted">
          {v.package} {v.installed} → {v.fixed ?? t('vulnerabilities.noFix')}
          {v.file ? ` · ${v.file}` : ''}
        </p>
        {d && (
          <p className="mt-[2px] text-[11.5px] break-words text-muted">
            {[
              d.by ? t('vulnerabilities.dismissal.byOn', { user: d.by, date: format.date(d.at) }) : t('vulnerabilities.dismissal.on', { date: format.date(d.at) }),
              d.everywhere && t('vulnerabilities.dismissal.everywhere'),
              d.note,
            ]
              .filter(Boolean)
              .join(' · ')}
          </p>
        )}
        {reopen.isError && (
          <p role="alert" className="mt-[2px] text-[11.5px] text-panne">
            {errorText(reopen.error)}
          </p>
        )}
      </div>
      <div className="flex shrink-0 items-center gap-3">
        {v.epss != null && (
          <span className="pt-[2px] text-[11px] whitespace-nowrap text-muted" title={t('vulnerabilities.epssHint')}>
            {t('vulnerabilities.epss', { percent: format.percent(v.epss * 100, v.epss < 0.1 ? 1 : 0) })}
          </span>
        )}
        {d ? (
          <button
            type="button"
            className={ICON_BUTTON}
            aria-label={t('vulnerabilities.dismissal.reopen')}
            title={t('vulnerabilities.dismissal.reopen')}
            disabled={reopen.isPending}
            onClick={() => reopen.mutate(d.id)}
          >
            <Undo2 className="size-[13px]" aria-hidden />
          </button>
        ) : (
          <button
            type="button"
            className={ICON_BUTTON}
            aria-label={t('vulnerabilities.dismiss.action')}
            title={t('vulnerabilities.dismiss.action')}
            onClick={() => setDismissing(true)}
          >
            <EyeOff className="size-[13px]" aria-hidden />
          </button>
        )}
      </div>
      {dismissing && <DismissDialog vulnerability={v} serverId={serverId} location={location.location} where={where} onClose={() => setDismissing(false)} />}
    </li>
  )
}

/** When the hub last downloaded what rates the vulnerabilities, and the last failure. */
function Feeds({ feeds }: { feeds: VulnFeedStatus[] }) {
  const { t } = useTranslation()
  const format = useFormat()
  const now = useNow(60_000)
  return (
    <ul className="flex flex-col gap-1 text-[11.5px] text-muted">
      {feeds.map((f) => (
        <li key={f.feed}>
          {t(`vulnerabilities.feeds.${f.feed}`)} ·{' '}
          {f.refreshed_at ? t('vulnerabilities.feeds.downloadedAgo', { ago: format.ago(f.refreshed_at, now) }) : t('vulnerabilities.feeds.never')}
          {f.error && (
            <span className="text-panne" title={f.error}>
              {' · '}
              {t('vulnerabilities.feeds.failed')}
            </span>
          )}
        </li>
      ))}
    </ul>
  )
}
