// Gzip sizes of the web build against the budget of size-budget.json. Used by
// check-size.mjs, which says how to run it.
import { readFileSync, readdirSync } from 'node:fs'
import { join } from 'node:path'
import { gzipSync } from 'node:zlib'

/** The budget's file, next to package.json: kB of gzip (1 kB = 1000 bytes) for each total of `measure`. */
export const BUDGET_FILE = 'size-budget.json'

/** The name of each total of the budget (see `measure`). */
export const TOTALS = {
  initial: 'Initial load',
  scripts: 'All scripts',
  styles: 'All styles',
}

/**
 * Gzip size of each script and style of a build (`dist`), and the totals the
 * budget limits: `initial`, the scripts and styles index.html names, which
 * every first visit downloads; all `scripts` and all `styles`, the chunks
 * loaded later included.
 */
export function measure(dist) {
  const assets = join(dist, 'assets')
  const files = readdirSync(assets)
    .filter((name) => name.endsWith('.js') || name.endsWith('.css'))
    .map((name) => ({ name, gzip: gzipSync(readFileSync(join(assets, name))).length }))
    .sort((a, b) => b.gzip - a.gzip || a.name.localeCompare(b.name))
  const html = readFileSync(join(dist, 'index.html'), 'utf8')
  const named = new Set([...html.matchAll(/(?:src|href)="\/assets\/([^"]+\.(?:js|css))"/g)].map((m) => m[1]))
  const sum = (keep) => files.filter(keep).reduce((total, f) => total + f.gzip, 0)
  return {
    files,
    totals: {
      initial: sum((f) => named.has(f.name)),
      scripts: sum((f) => f.name.endsWith('.js')),
      styles: sum((f) => f.name.endsWith('.css')),
    },
  }
}

/** The totals above their budget, as errors; a total without a budget is one too. */
export function overBudget(totals, budget) {
  return Object.entries(totals).flatMap(([key, bytes]) => {
    const limit = budget[key]
    if (typeof limit !== 'number') return [`${BUDGET_FILE} has no budget for "${key}".`]
    return bytes > limit * 1000 ? [`${TOTALS[key]}: ${kB(bytes)} kB, over the budget of ${limit} kB.`] : []
  })
}

const kB = (bytes) => (bytes / 1000).toFixed(1)

/** A Markdown report: each total against its budget, then the largest files. */
export function report({ files, totals }, budget, largest = 10) {
  const rows = Object.entries(totals).map(([key, bytes]) => {
    const limit = budget[key]
    const state = typeof limit === 'number' && bytes <= limit * 1000 ? 'ok' : '**over**'
    return `| ${TOTALS[key]} | ${kB(bytes)} kB | ${limit ?? '-'} kB | ${state} |`
  })
  const top = files.slice(0, largest).map((f) => `| \`${f.name}\` | ${kB(f.gzip)} kB |`)
  return [
    '### Web bundle size (gzip)',
    '',
    '| Total | Size | Budget | Status |',
    '| --- | --- | --- | --- |',
    ...rows,
    '',
    `Largest of ${files.length} files:`,
    '',
    '| File | Size |',
    '| --- | --- |',
    ...top,
    '',
  ].join('\n')
}
