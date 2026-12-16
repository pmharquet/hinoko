import type { ProjectSummary, ServerSummary, VulnerabilityOverview, VulnLocation } from '../api/types'
import { advisoryUrl, type Filters, selectLocations } from './filters'

/** A location as the file names it: the system, an image, or a project with its name. */
function place(l: VulnLocation, projects: ProjectSummary[]) {
  if (l.kind === 'project') {
    const id = l.project_id
    return { kind: l.kind, project_id: id, project: projects.find((p) => p.id === id)?.name ?? null }
  }
  return l
}

/**
 * The vulnerabilities the filters select, with every detail the page has, as one flat list.
 * Dismissed ones are always in, with their mark.
 */
export function vulnerabilityExport(overview: VulnerabilityOverview, filters: Filters, servers: ServerSummary[], projects: ProjectSummary[], now = new Date()) {
  const selection = { ...filters, dismissed: true }
  const shown = overview.servers.filter((s) => filters.server === 'all' || s.server_id === filters.server)
  const named = (serverId: string) => ({ server_id: serverId, server: servers.find((s) => s.id === serverId)?.name ?? null })
  const locations = shown.flatMap((s) => selectLocations(s, selection, projects).map((l) => ({ server: s, ...l })))
  const where = ({ server, location }: (typeof locations)[number]) => ({ ...named(server.server_id), location: place(location.location, projects) })

  return {
    exported_at: now.toISOString(),
    filters: {
      severity: filters.severity,
      location: filters.location,
      server: filters.server,
      project: filters.project,
      exploited: filters.exploited,
      fixable: filters.fixable,
    },
    servers: shown.map((s) => ({ id: s.server_id, name: named(s.server_id).server, scanned_at: s.scanned_at, scanner_version: s.scanner_version })),
    vulnerabilities: locations.flatMap((l) =>
      l.shown.map((v) => ({
        ...where(l),
        os: l.location.os,
        containers: l.location.containers,
        files: l.location.files,
        id: v.id,
        title: v.title,
        severity: v.severity,
        package: v.package,
        installed: v.installed,
        fixed: v.fixed,
        file: v.file,
        exploited_since: v.exploited_since,
        epss: v.epss,
        advisory: advisoryUrl(v.id),
        dismissal: v.dismissal,
      })),
    ),
    end_of_life: locations.flatMap((l) => l.location.end_of_life.map((e) => ({ ...where(l), ...e }))),
    scan_errors: locations.filter((l) => l.location.error).map((l) => ({ ...where(l), error: l.location.error })),
  }
}

/** Saves the export as `hinoko-vulnerabilities-<date>.json`. */
export function downloadJson(data: ReturnType<typeof vulnerabilityExport>) {
  const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' }))
  const a = Object.assign(document.createElement('a'), { href: url, download: `hinoko-vulnerabilities-${data.exported_at.slice(0, 10)}.json` })
  a.click()
  URL.revokeObjectURL(url)
}
