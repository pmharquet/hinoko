import { Link, useLocation } from '@tanstack/react-router'
import { Box, FolderClosed, RotateCw, Server } from 'lucide-react'
import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useServers } from '../api/hub'
import { useProjects } from '../api/projects'
import { useSettings } from '../api/settings'
import type {
  LocationVulnerabilities,
  ProjectSummary,
  ServerSummary,
  ServerVulnerabilities,
  VulnFeedStatus,
  Vulnerability,
  VulnSeverity,
} from '../api/types'
import { serverAnchor, useScanVulnerabilities, useSetScanReminder, useVulnerabilities } from '../api/vulnerabilities'
import { Dialog } from '../components/Dialog'
import { DocsLink } from '../components/DocsLink'
import { Dropdown } from '../components/Dropdown'
import { HubError } from '../components/HubError'
import { Panel } from '../components/Panel'
import { Rise } from '../components/Rise'
import { StatusPill, type Tone } from '../components/StatusPill'
import { useApiError } from '../lib/apiError'
import { useFormat } from '../lib/format'
import { CHIP, CONFIRM, SECONDARY } from '../lib/styles'
import { useNow } from '../lib/useNow'

const ALL = 'all'
type LocationKind = LocationVulnerabilities['location']['kind']

/** From the least severe, like `VulnSeverity` on the hub. */
const SEVERITIES: VulnSeverity[] = ['unknown', 'low', 'medium', 'high', 'critical']
const rank = (severity: VulnSeverity) => SEVERITIES.indexOf(severity)

const SEVERITY_TONE: Record<VulnSeverity, Tone> = {
  critical: 'panne',
  high: 'attention',
  medium: 'surveiller',
  low: 'veille',
  unknown: 'veille',
}

const LOCATION_ORDER: Record<LocationKind, number> = { host: 0, project: 1, image: 2 }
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

interface Filters {
  severity: VulnSeverity | typeof ALL
  location: LocationKind | typeof ALL
  server: string
  project: string
  exploited: boolean
  fixable: boolean
}

/** Where a vulnerability is described: NVD for a CVE, GitHub for its advisories, else OSV. */
function advisoryUrl(id: string) {
  if (id.startsWith('CVE-')) return `https://nvd.nist.gov/vuln/detail/${id}`
  if (id.startsWith('GHSA-')) return `https://github.com/advisories/${id}`
  return `https://osv.dev/vulnerability/${encodeURIComponent(id)}`
}

const matches = (v: Vulnerability, f: Filters) =>
  (f.severity === ALL || rank(v.severity) >= rank(f.severity)) && (!f.exploited || !!v.exploited_since) && (!f.fixable || !!v.fixed)

/** The vulnerabilities of every server's packages, images and projects, from each one's last scan. */
export function VulnerabilitiesPage() {
  const { t } = useTranslation()
  const { data, isError, isFetching, refetch } = useVulnerabilities()
  const { data: servers = [] } = useServers()
  const { data: projects = [] } = useProjects()
  const { data: settings } = useSettings()
  const { hash } = useLocation()
  const [filters, setFilters] = useState<Filters>({ severity: ALL, location: ALL, server: ALL, project: ALL, exploited: false, fixable: false })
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
  const exploited = data?.servers.flatMap((s) => s.locations).reduce((n, l) => n + l.vulnerabilities.filter((v) => v.exploited_since).length, 0) ?? 0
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
  const vulnFilter = filters.severity !== ALL || filters.exploited || filters.fixable

  const locations = vulns.locations
    .filter((l) => filters.location === ALL || l.location.kind === filters.location)
    .filter((l) => filters.project === ALL || (l.location.kind === 'project' && l.location.project_id === filters.project))
    .map((l) => ({ location: l, shown: l.vulnerabilities.filter((v) => matches(v, filters)) }))
    // Picking a severity, the exploited ones or those with a fix keeps the locations with one.
    .filter(({ location, shown }) => !vulnFilter || shown.length > 0 || (location.end_of_life.length > 0 && filters.severity === ALL && !filters.exploited))
    .sort((a, b) => LOCATION_ORDER[a.location.location.kind] - LOCATION_ORDER[b.location.location.kind] || placeName(a.location, projects).localeCompare(placeName(b.location, projects)))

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
          <LocationPanel key={placeKey(location)} location={location} shown={shown} filtered={vulnFilter} projects={projects} />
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

const placeKey = (l: LocationVulnerabilities) =>
  l.location.kind === 'image' ? `image:${l.location.image}` : l.location.kind === 'project' ? `project:${l.location.project_id}` : 'host'

function placeName(l: LocationVulnerabilities, projects: ProjectSummary[]) {
  if (l.location.kind === 'image') return l.location.image
  if (l.location.kind === 'project') {
    const id = l.location.project_id
    return projects.find((p) => p.id === id)?.name ?? ''
  }
  return ''
}

function LocationPanel({
  location,
  shown,
  filtered,
  projects,
}: {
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
          {placeName(location, projects)}
        </Link>
      ) : (
        t('vulnerabilities.location.removedProject')
      )
    ) : location.location.kind === 'image' ? (
      <span className="font-mono">{location.location.image}</span>
    ) : (
      t('vulnerabilities.location.host')
    )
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
            <VulnerabilityRow key={`${v.id}-${v.package}-${v.installed}-${v.file ?? ''}`} vulnerability={v} />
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
            {t(filtered && location.vulnerabilities.length > 0 ? 'vulnerabilities.noneFiltered' : 'vulnerabilities.none')}
          </p>
        )
      )}
    </Panel>
  )
}

function VulnerabilityRow({ vulnerability: v }: { vulnerability: Vulnerability }) {
  const { t } = useTranslation()
  const format = useFormat()
  return (
    <li className="flex flex-wrap items-start gap-x-4 gap-y-1 px-5 py-3">
      <div className="min-w-0 flex-1">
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
        </p>
        {v.title && <p className="mt-[2px] truncate text-[12px] text-muted">{v.title}</p>}
        <p className="mt-[2px] font-mono text-[11.5px] break-all text-muted">
          {v.package} {v.installed} → {v.fixed ?? t('vulnerabilities.noFix')}
          {v.file ? ` · ${v.file}` : ''}
        </p>
      </div>
      {v.epss != null && (
        <span className="shrink-0 pt-[2px] text-[11px] whitespace-nowrap text-muted" title={t('vulnerabilities.epssHint')}>
          {t('vulnerabilities.epss', { percent: format.percent(v.epss * 100, v.epss < 0.1 ? 1 : 0) })}
        </span>
      )}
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
