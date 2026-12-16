import type { LocationVulnerabilities, ProjectSummary, ServerVulnerabilities, Vulnerability, VulnLocation, VulnSeverity } from '../api/types'

export const ALL = 'all'
export type LocationKind = VulnLocation['kind']

/** From the least severe, like `VulnSeverity` on the hub. */
export const SEVERITIES: VulnSeverity[] = ['unknown', 'low', 'medium', 'high', 'critical']
const rank = (severity: VulnSeverity) => SEVERITIES.indexOf(severity)

const LOCATION_ORDER: Record<LocationKind, number> = { host: 0, project: 1, image: 2 }

export interface Filters {
  severity: VulnSeverity | typeof ALL
  location: LocationKind | typeof ALL
  server: string
  project: string
  exploited: boolean
  fixable: boolean
  /** Show the vulnerabilities marked as needing no action. */
  dismissed: boolean
}

export const NO_FILTER: Filters = { severity: ALL, location: ALL, server: ALL, project: ALL, exploited: false, fixable: false, dismissed: false }

/** Where a vulnerability is described: NVD for a CVE, GitHub for its advisories, else OSV. */
export function advisoryUrl(id: string) {
  if (id.startsWith('CVE-')) return `https://nvd.nist.gov/vuln/detail/${id}`
  if (id.startsWith('GHSA-')) return `https://github.com/advisories/${id}`
  return `https://osv.dev/vulnerability/${encodeURIComponent(id)}`
}

/** The filters on the vulnerabilities themselves, the dismissed ones aside. */
export const filtersVulnerabilities = (f: Filters) => f.severity !== ALL || f.exploited || f.fixable

export const matches = (v: Vulnerability, f: Filters) =>
  (f.dismissed || !v.dismissal) &&
  (f.severity === ALL || rank(v.severity) >= rank(f.severity)) &&
  (!f.exploited || !!v.exploited_since) &&
  (!f.fixable || !!v.fixed)

export const placeKey = (l: VulnLocation) => (l.kind === 'image' ? `image:${l.image}` : l.kind === 'project' ? `project:${l.project_id}` : 'host')

/** The image or the project's name; empty for the system. */
export function placeName(l: VulnLocation, projects: ProjectSummary[]) {
  if (l.kind === 'image') return l.image
  if (l.kind === 'project') {
    const id = l.project_id
    return projects.find((p) => p.id === id)?.name ?? ''
  }
  return ''
}

/** A server's locations the filters keep, each with its vulnerabilities they keep: the system, then projects, then images. */
export function selectLocations(vulns: ServerVulnerabilities, f: Filters, projects: ProjectSummary[]) {
  const vulnFilter = filtersVulnerabilities(f)
  return (
    vulns.locations
      .filter((l) => f.location === ALL || l.location.kind === f.location)
      .filter((l) => f.project === ALL || (l.location.kind === 'project' && l.location.project_id === f.project))
      .map((l) => ({ location: l, shown: l.vulnerabilities.filter((v) => matches(v, f)) }))
      // Picking a severity, the exploited ones or those with a fix keeps the locations with one.
      .filter(({ location, shown }) => !vulnFilter || shown.length > 0 || (location.end_of_life.length > 0 && f.severity === ALL && !f.exploited))
      .sort(
        (a, b) =>
          LOCATION_ORDER[a.location.location.kind] - LOCATION_ORDER[b.location.location.kind] ||
          placeName(a.location.location, projects).localeCompare(placeName(b.location.location, projects)),
      )
  )
}

export type SelectedLocation = { location: LocationVulnerabilities; shown: Vulnerability[] }
