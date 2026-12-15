import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { authError } from '../src/lib/authError.ts'

const en = JSON.parse(readFileSync(new URL('../src/locales/en.json', import.meta.url), 'utf8'))
const message = (key) => key.split('.').reduce((node, part) => node?.[part], en)

test('a wrong password says so, without the hub’s message', () => {
  assert.deepEqual(authError(false, 401, 'invalid username or password'), { key: 'auth.signInFailed', details: false })
  assert.equal(message('auth.signInFailed'), 'Wrong username or password.')
})

test('an error the form doesn’t know keeps the hub’s message for the details', () => {
  assert.deepEqual(authError(false, 500, 'database unavailable'), { key: 'auth.signInError', details: true })
  assert.deepEqual(authError(false, 502, 'HTTP 502'), { key: 'auth.signInError', details: true })
  assert.deepEqual(authError(true, 400, 'username too long'), { key: 'auth.setupFailed', details: true })
  for (const key of ['auth.signInError', 'auth.setupFailed']) assert.doesNotMatch(message(key), /\{\{/)
})

test('throttling, a wrong setup token and a finished setup have their own message', () => {
  assert.equal(authError(false, 429, 'too many attempts').key, 'auth.tooManyAttempts')
  assert.equal(authError(true, 429, 'busy').key, 'errors.busy')
  assert.equal(authError(true, 403, 'invalid_setup_token').key, 'auth.wrongSetupToken')
  assert.equal(authError(true, 409, 'setup already done').key, 'auth.setupDone')
})

test('every message it picks exists', () => {
  const cases = [
    [false, 401, ''],
    [false, 429, ''],
    [false, 429, 'busy'],
    [false, 500, ''],
    [true, 403, 'invalid_setup_token'],
    [true, 409, ''],
    [true, 500, ''],
  ]
  for (const [setup, status, error] of cases) {
    const { key } = authError(setup, status, error)
    assert.equal(typeof message(key), 'string', key)
  }
})
