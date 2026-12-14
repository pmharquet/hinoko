import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import { gzipSync } from 'node:zlib'
import { measure, overBudget, report } from './size.mjs'

/** A build: index.html naming the entry script and style, a lazy chunk, and a font that is not counted. */
const dist = mkdtempSync(join(tmpdir(), 'hinoko-size-'))
after(() => rmSync(dist, { recursive: true, force: true }))
mkdirSync(join(dist, 'assets'))
const files = {
  'index-a1.js': 'console.log("entry");'.repeat(400),
  'index-b2.css': 'body{color:red}'.repeat(50),
  'Lazy-c3.js': 'export const x = 1',
  'font-d4.woff2': 'not text',
}
for (const [name, content] of Object.entries(files)) writeFileSync(join(dist, 'assets', name), content)
writeFileSync(
  join(dist, 'index.html'),
  '<script type="module" crossorigin src="/assets/index-a1.js"></script><link rel="stylesheet" crossorigin href="/assets/index-b2.css">',
)
const gzip = (name) => gzipSync(files[name]).length

test('measures the initial load, all scripts and all styles', () => {
  const { files: measured, totals } = measure(dist)
  assert.deepEqual(totals, {
    initial: gzip('index-a1.js') + gzip('index-b2.css'),
    scripts: gzip('index-a1.js') + gzip('Lazy-c3.js'),
    styles: gzip('index-b2.css'),
  })
  assert.deepEqual(
    measured.map((f) => f.name),
    ['index-a1.js', 'index-b2.css', 'Lazy-c3.js'],
    'scripts and styles only, the largest first',
  )
})

test('fails a total over its budget, and a total without one', () => {
  const totals = { initial: 150_000, scripts: 200_001, styles: 9_000 }
  assert.deepEqual(overBudget(totals, { initial: 150, scripts: 200, styles: 10 }), ['All scripts: 200.0 kB, over the budget of 200 kB.'])
  assert.deepEqual(overBudget(totals, { initial: 150, scripts: 300 }), ['size-budget.json has no budget for "styles".'])
})

test('reports each total against its budget, then the largest files', () => {
  const sizes = { files: [{ name: 'index-a1.js', gzip: 1234 }], totals: { initial: 1234, scripts: 1234, styles: 0 } }
  const markdown = report(sizes, { initial: 1, scripts: 2, styles: 1 })
  assert.match(markdown, /\| Initial load \| 1\.2 kB \| 1 kB \| \*\*over\*\* \|/)
  assert.match(markdown, /\| All scripts \| 1\.2 kB \| 2 kB \| ok \|/)
  assert.match(markdown, /\| `index-a1\.js` \| 1\.2 kB \|/)
})
