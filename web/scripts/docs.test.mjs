import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { DOCS, anchor, docsUrl } from '../src/lib/docs.ts'

const BLOB = 'https://github.com/pmharquet/hinoko/blob'

test('links to the docs at the release tag of the hub', () => {
  assert.equal(docsUrl('behindCdn', '0.3.0'), `${BLOB}/v0.3.0/docs/production.md#behind-a-cdn`)
  assert.equal(docsUrl('vpn', '1.12.4'), `${BLOB}/v1.12.4/docs/vpn.md`)
  assert.equal(docsUrl('environment', '0.4.0'), `${BLOB}/v0.4.0/docs/configuration.md#environment-variables`)
  assert.equal(docsUrl('accessLog', '0.4.0'), `${BLOB}/v0.4.0/docs/production.md#access-log`)
})

test('links to main, the latest release, for a version that is not a release', () => {
  assert.equal(docsUrl('vpn', undefined), `${BLOB}/main/docs/vpn.md`)
  assert.equal(docsUrl('vpn', '0.4.0-dev'), `${BLOB}/main/docs/vpn.md`)
  assert.equal(docsUrl('vpn', 'unknown'), `${BLOB}/main/docs/vpn.md`)
})

test('anchors headings like GitHub', () => {
  assert.equal(anchor('Behind a CDN'), 'behind-a-cdn')
  assert.equal(anchor('The hub behind its own proxy'), 'the-hub-behind-its-own-proxy')
  assert.equal(anchor('Back up and restore'), 'back-up-and-restore')
  assert.equal(anchor('Network & domains'), 'network--domains')
  assert.equal(anchor("hinoko's port"), 'hinokos-port')
  assert.equal(anchor('A git project shows "Not found" while its folder is there'), 'a-git-project-shows-not-found-while-its-folder-is-there')
  assert.equal(anchor('The reverse proxy does not start'), 'the-reverse-proxy-does-not-start')
})

test('every linked page and heading exists in docs/', () => {
  for (const [section, { page, heading }] of Object.entries(DOCS)) {
    const text = readFileSync(new URL(`../../docs/${page}.md`, import.meta.url), 'utf8')
    const escaped = heading?.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
    if (heading) assert.match(text, new RegExp(`^#{1,6} ${escaped}\\r?$`, 'm'), `${section}: no heading "${heading}" in docs/${page}.md`)
  }
})
