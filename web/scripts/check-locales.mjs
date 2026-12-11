// Checks that every message file in src/locales matches en.json:
// - same keys (a plural key counts once, whatever its forms);
// - the plural forms each language needs (Intl.PluralRules), and no other;
// - the same {{placeholders}} (`count` may be left out);
// - no empty message;
// - typography: non-breaking space before French : ; ? !, full-width
//   punctuation after Chinese and Japanese text.
// Run by `npm run check:locales` (and in CI).
import { readFileSync } from 'node:fs'

const LOCALES = ['en', 'fr', 'zh-CN', 'pt-BR', 'es', 'de', 'ja']
const SOURCE = 'en'
/** Forms CLDR lists but that the UI never needs (e.g. French `many` is for millions). */
const OPTIONAL_FORMS = new Set(['many'])
const PLURAL_SUFFIX = /_(zero|one|two|few|many|other)$/

const errors = []
const fail = (locale, key, message) => errors.push(`${locale}.json ${key}: ${message}`)

function flatten(node, prefix = '') {
  return Object.entries(node).flatMap(([k, v]) =>
    v !== null && typeof v === 'object' ? flatten(v, `${prefix}${k}.`) : [[`${prefix}${k}`, v]],
  )
}

/** Base key → { plural, forms: Map(form → text) }. */
function load(locale) {
  const path = new URL(`../src/locales/${locale}.json`, import.meta.url)
  const messages = new Map()
  for (const [key, value] of flatten(JSON.parse(readFileSync(path, 'utf8')))) {
    if (typeof value !== 'string' || value.trim() === '') fail(locale, key, 'empty or not a string')
    const match = key.match(PLURAL_SUFFIX)
    const base = match ? key.slice(0, match.index) : key
    const entry = messages.get(base) ?? { plural: !!match, forms: new Map() }
    if (entry.plural !== !!match) fail(locale, base, 'mixes plural forms and a plain message')
    entry.forms.set(match ? match[1] : '', String(value))
    messages.set(base, entry)
  }
  return messages
}

const placeholders = (entry) =>
  new Set([...entry.forms.values()].flatMap((text) => [...text.matchAll(/\{\{\s*([\w.]+)[^}]*\}\}/g)].map((m) => m[1])))

const source = load(SOURCE)

for (const locale of LOCALES) {
  const messages = locale === SOURCE ? source : load(locale)
  const categories = new Intl.PluralRules(locale).resolvedOptions().pluralCategories

  for (const key of source.keys()) if (!messages.has(key)) fail(locale, key, 'missing')
  for (const [key, entry] of messages) {
    const reference = source.get(key)
    if (!reference) {
      fail(locale, key, `not in ${SOURCE}.json`)
      continue
    }
    if (entry.plural !== reference.plural) fail(locale, key, reference.plural ? 'must be a plural' : 'must not be a plural')
    if (entry.plural) {
      for (const form of categories)
        if (!OPTIONAL_FORMS.has(form) && !entry.forms.has(form)) fail(locale, key, `missing plural form "${form}"`)
      for (const form of entry.forms.keys())
        if (!categories.includes(form)) fail(locale, key, `plural form "${form}" is not used in ${locale}`)
    }

    const expected = placeholders(reference)
    const actual = placeholders(entry)
    for (const name of expected) if (name !== 'count' && !actual.has(name)) fail(locale, key, `missing {{${name}}}`)
    for (const name of actual) if (!expected.has(name)) fail(locale, key, `unknown {{${name}}}`)

    for (const [form, text] of entry.forms) {
      const at = form ? `${key}_${form}` : key
      if (locale === 'fr') {
        if (/ [:;?!»]|« /.test(text)) fail(locale, at, 'use a non-breaking space (\\u00a0) around : ; ? ! « »')
        if (/'/.test(text)) fail(locale, at, 'use the typographic apostrophe ’')
      }
      if ((locale === 'ja' || locale === 'zh-CN') && /[぀-ヿ㐀-鿿][,:;!?()]/.test(text))
        fail(locale, at, 'use full-width punctuation after CJK text')
    }
  }
}

if (errors.length) {
  console.error(`${errors.length} problem(s) in the message files:\n${errors.map((e) => `  ${e}`).join('\n')}`)
  process.exit(1)
}
console.log(`Message files OK (${LOCALES.length} locales, ${source.size} messages).`)
