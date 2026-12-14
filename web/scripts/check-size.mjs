// Fails when the web build is over its budget (size-budget.json, kB of gzip).
// Run by `npm run check:size` after `npm run build` (and in CI, which also
// writes the sizes to the job's summary). Raise a budget in the pull request
// that needs it, and say why there.
import { appendFileSync, readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { BUDGET_FILE, measure, overBudget, report } from './size.mjs'

const budget = JSON.parse(readFileSync(new URL(`../${BUDGET_FILE}`, import.meta.url), 'utf8'))
const sizes = measure(fileURLToPath(new URL('../dist', import.meta.url)))
const markdown = report(sizes, budget)

console.log(markdown)
if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, `${markdown}\n`)

const errors = overBudget(sizes.totals, budget)
if (errors.length) {
  console.error(`The web build is over its budget. Make it smaller, or raise the budget in ${BUDGET_FILE} with the reason in the pull request:\n` + errors.map((e) => `  ${e}`).join('\n'))
  process.exit(1)
}
