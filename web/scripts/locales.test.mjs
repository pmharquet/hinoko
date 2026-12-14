import assert from 'node:assert/strict'
import { test } from 'node:test'
import { LENGTH_BUDGET, LOCALES, checkLocales } from './locales.mjs'

/** The same messages in every locale, but for `overrides[locale]`. */
const files = (messages, overrides = {}) => Object.fromEntries(LOCALES.map((locale) => [locale, overrides[locale] ?? messages]))

test('accepts matching files', () => {
  const { errors, warnings, messages } = checkLocales(files({ a: { title: 'Servers', empty: 'No server yet.' } }))
  assert.deepEqual(errors, [])
  assert.deepEqual(warnings, [])
  assert.equal(messages, 2)
})

test('fails on a sentence under two keys, in every locale holding it', () => {
  const { errors } = checkLocales(files({ deploy: { offline: 'The server went offline.' }, backup: { offline: 'The server went offline.' } }))
  assert.equal(errors.length, LOCALES.length)
  assert.match(errors[0], /^en\.json deploy\.offline, backup\.offline: the same sentence under several keys/)
})

test('fails on a sentence only one translation repeats', () => {
  const en = { a: 'The server is offline.', b: 'The server went offline.' }
  const { errors } = checkLocales(files(en, { de: { a: 'Der Server ist offline.', b: 'Der Server ist offline.' } }))
  assert.deepEqual(errors, ['de.json a, b: the same sentence under several keys: use one key, or point the others at it with $t(key)'])
})

test('lets labels and the forms of a plural repeat', () => {
  const plural = { count_one: '{{count}} item.', count_other: '{{count}} item.', count_few: '{{count}} item.', count_many: '{{count}} item.' }
  const { errors } = checkLocales(files({ nav: { servers: 'Servers' }, network: { servers: 'Servers' }, ...plural }))
  assert.deepEqual(errors.filter((e) => /same sentence/.test(e)), [])
})

test('lets the keys of SAME_SENTENCE share a sentence', () => {
  const messages = { deploy: { error: { interrupted: 'Interrupted.' } }, backups: { error: { interrupted: 'Interrupted.' } } }
  assert.deepEqual(checkLocales(files(messages)).errors, [])
})

test('accepts a $t() reference in place of a repeated sentence', () => {
  const messages = { deploy: { offline: 'The server went offline.' }, backup: { offline: '$t(deploy.offline)' }, terminal: { offline: '$t(deploy.offline)' } }
  assert.deepEqual(checkLocales(files(messages)).errors, [])
})

test('fails on a $t() reference to no message, or to another reference', () => {
  const messages = { a: '$t(missing)', b: 'Text.', c: '$t(b)', d: '$t(c)' }
  assert.deepEqual(checkLocales(files(messages)).errors, ['en.json a: $t(missing) points at no message', 'en.json d: $t(c) must point at a plain message'])
})

test('fails on a $t() reference a locale translates or adds', () => {
  const en = { a: 'Text.', b: '$t(a)', c: 'Other text.' }
  const { errors } = checkLocales(files(en, { fr: { a: 'Texte.', b: 'Texte bis.', c: '$t(a)' } }))
  assert.deepEqual(errors, ['fr.json b: must be $t(a), like en.json', 'fr.json c: must be a text, like en.json'])
})

test('warns about an English message over the budget, markup left out', () => {
  const long = 'x'.repeat(LENGTH_BUDGET + 1)
  const fits = `<b>${'x'.repeat(LENGTH_BUDGET)}</b>`
  const { errors, warnings } = checkLocales(files({ hint: { long, fits } }))
  assert.deepEqual(errors, [])
  assert.deepEqual(warnings, [`en.json hint.long: ${LENGTH_BUDGET + 1} characters`])
})

test('still fails on a missing key', () => {
  const { errors } = checkLocales(files({ a: 'Text.', b: 'Label' }, { ja: { a: 'テキスト。' } }))
  assert.deepEqual(errors, ['ja.json b: missing'])
})
