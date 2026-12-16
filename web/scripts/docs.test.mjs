import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { DOCS, anchor, docsUrl } from '../src/lib/docs.ts'

const SITE = 'https://pmharquet.github.io/hinoko'

test('links to a page of the docs site, and to a section of it', () => {
  assert.equal(docsUrl('behindCdn'), `${SITE}/production/#behind-a-cdn`)
  assert.equal(docsUrl('vpn'), `${SITE}/vpn/`)
  assert.equal(docsUrl('environment'), `${SITE}/configuration/#environment-variables`)
  assert.equal(docsUrl('accessLog'), `${SITE}/production/#access-log`)
})

test('anchors headings like the docs site and GitHub', () => {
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
