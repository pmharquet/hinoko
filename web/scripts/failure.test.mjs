import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { failure } from '../src/lib/failure.ts'

const en = JSON.parse(readFileSync(new URL('../src/locales/en.json', import.meta.url), 'utf8'))

/** An answer of the hub, like `HttpError`: its error code as the message. */
function answer(code, status, detail) {
  return Object.assign(new Error(code), { status, detail })
}

test('a code the UI knows gets its message, and the hub’s detail goes to the details', () => {
  assert.deepEqual(failure(answer('server_offline', 409), en.errors), { code: 'server_offline', detail: '', details: undefined })
  const docker = failure(answer('docker_failed', 502, 'port is already allocated'), en.errors)
  assert.deepEqual(docker, { code: 'docker_failed', detail: 'port is already allocated', details: 'port is already allocated' })
  assert.doesNotMatch(en.errors.docker_failed, /\{\{detail\}\}/)
})

test('anything else gets the generic message, its own words in the details only', () => {
  assert.deepEqual(failure(answer('HTTP 502', 502), en.errors), { code: 'generic', detail: '', details: 'HTTP 502' })
  assert.deepEqual(failure(new TypeError('Failed to fetch'), en.errors), { code: 'generic', detail: '', details: 'Failed to fetch' })
  assert.deepEqual(failure('boom', en.errors), { code: 'generic', detail: '', details: 'boom' })
  // Not an answer of the hub: a message that happens to be a code is not one.
  assert.equal(failure(new Error('timeout'), en.errors).code, 'generic')
  assert.equal(en.errors.generic, 'The request failed. Try again.')
  for (const locale of ['en', 'fr', 'zh-CN', 'pt-BR', 'es', 'de', 'ja']) {
    const messages = JSON.parse(readFileSync(new URL(`../src/locales/${locale}.json`, import.meta.url), 'utf8'))
    assert.doesNotMatch(messages.errors.generic, /\{\{/, locale)
  }
})
