// Fails on a known vulnerability in the packages the UI ships, not its build
// tools. Run by `npm run check:audit` (and in CI), which pipes the report of
// `npm audit --omit=dev --json` in. An advisory that can't be fixed yet goes
// in audit-ignore.json with its reason: [{ "id": "GHSA-…", "reason": "…" }].
import { readFileSync } from 'node:fs'
import { IGNORE_FILE, checkAudit } from './audit.mjs'

let input = ''
for await (const chunk of process.stdin) input += chunk
let report
try {
  report = JSON.parse(input)
} catch {
  console.error(`npm audit gave no JSON report:\n${input}`)
  process.exit(1)
}
const ignore = JSON.parse(readFileSync(new URL(`../${IGNORE_FILE}`, import.meta.url), 'utf8'))
const { errors, warnings, advisories } = checkAudit(report, ignore)

if (warnings.length) console.warn(warnings.join('\n'))
if (errors.length) {
  console.error(
    `${errors.length} problem(s) with npm audit. Update the package, or allow the advisory in ${IGNORE_FILE} with its reason:\n` +
      errors.map((e) => `  ${e}`).join('\n'),
  )
  process.exit(1)
}
console.log(`npm audit OK (${advisories} allowed advisories).`)
