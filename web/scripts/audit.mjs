// Checks a report of `npm audit --json` against the allow list of
// audit-ignore.json. Used by check-audit.mjs, which says how to run it.

/** The allow list's file, next to package.json. */
export const IGNORE_FILE = 'audit-ignore.json'

/** An advisory's GHSA id, read from its URL; npm's own number when it has none. */
const advisoryId = (via) => via.url?.match(/GHSA(-[0-9a-z]{4}){3}$/)?.[0] ?? String(via.source)

/**
 * Lists the advisories of `report` that `ignore` (`[{ id, reason }]`) doesn't
 * allow, as errors. An allowed advisory needs a reason. One the report no
 * longer holds is a warning, so the list doesn't keep stale entries.
 */
export function checkAudit(report, ignore) {
  if (report?.error) return { errors: [`npm audit failed: ${report.error.summary ?? report.error.code}`], warnings: [], advisories: 0 }
  if (!report?.vulnerabilities) return { errors: ['npm audit gave no report'], warnings: [], advisories: 0 }

  // A package lists its own advisories as objects, and the packages it brings
  // the vulnerability through as names: each advisory is counted once.
  const advisories = new Map()
  for (const { via } of Object.values(report.vulnerabilities)) {
    for (const advisory of via) if (typeof advisory === 'object') advisories.set(advisoryId(advisory), advisory)
  }

  const allowed = new Set(ignore.map((entry) => entry.id))
  const errors = [
    ...ignore.filter((entry) => !entry.reason?.trim()).map((entry) => `${IGNORE_FILE} ${entry.id}: give the reason the advisory is ignored`),
    ...[...advisories]
      .filter(([id]) => !allowed.has(id))
      .map(([id, { name, severity, title, url }]) => `${id} ${name} (${severity}): ${title} ${url ?? ''}`.trimEnd()),
  ]
  const warnings = ignore
    .filter((entry) => !advisories.has(entry.id))
    .map((entry) => `${IGNORE_FILE} ${entry.id}: npm audit no longer reports it. Remove it.`)
  return { errors, warnings, advisories: advisories.size }
}
