// The checks of `npm run check:locales`, on parsed message files (see
// check-locales.mjs). Every locale must match en.json:
// - same keys (a plural key counts once, whatever its forms);
// - the plural forms each language needs (Intl.PluralRules), and no other;
// - the same {{placeholders}} (`count` may be left out);
// - no empty message;
// - typography: non-breaking space before French : ; ? !, full-width
//   punctuation after Chinese and Japanese text;
// - a sentence under one key only: a second key holding it reuses it with a
//   `$t(key)` reference, the same in every locale.
// A message of en.json longer than the length budget is a warning.

export const LOCALES = ['en', 'fr', 'zh-CN', 'pt-BR', 'es', 'de', 'ja']
export const SOURCE = 'en'
/** Characters of an English message, markup left out, above which `check:locales` warns. */
export const LENGTH_BUDGET = 110
/**
 * Keys that may hold the same English sentence, because other languages
 * translate them differently. Each group with the reason.
 */
export const SAME_SENTENCE = [
  // French, Spanish and Portuguese agree the participle with the deployment or the backup.
  ['deploy.error.interrupted', 'backups.error.interrupted'],
]

/** Forms CLDR lists but that the UI never needs (e.g. French `many` is for millions). */
const OPTIONAL_FORMS = new Set(['many'])
const PLURAL_SUFFIX = /_(zero|one|two|few|many|other)$/
/** A message that is another one: i18next nesting. */
const REFERENCE = /^\$t\(([\w.-]+)\)$/
/** A message that ends like a sentence, in any of the locales. */
const SENTENCE = /[.?!。？！]$/

function flatten(node, prefix = '') {
  return Object.entries(node).flatMap(([k, v]) =>
    v !== null && typeof v === 'object' ? flatten(v, `${prefix}${k}.`) : [[`${prefix}${k}`, v]],
  )
}

const placeholders = (entry) =>
  new Set([...entry.forms.values()].flatMap((text) => [...text.matchAll(/\{\{\s*([\w.]+)[^}]*\}\}/g)].map((m) => m[1])))

/** The text a reader sees, without the `<b>`, `<a>`… tags of `<Trans>`. */
const visible = (text) => text.replace(/<\/?\w+>/g, '')

/**
 * Checks parsed message files, `files[locale]` being the content of
 * `<locale>.json`. Returns the problems (`errors`), the `warnings` and the
 * number of messages of en.json.
 */
export function checkLocales(files) {
  const errors = []
  const warnings = []
  const fail = (locale, key, message) => errors.push(`${locale}.json ${key}: ${message}`)

  /** Base key → { plural, forms: Map(form → text) }. */
  function load(locale) {
    const messages = new Map()
    for (const [key, value] of flatten(files[locale])) {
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

  const source = load(SOURCE)
  const reference = (entry) => (entry.plural ? null : (entry.forms.get('')?.match(REFERENCE)?.[1] ?? null))

  for (const [key, entry] of source) {
    const target = reference(entry)
    if (target === null) continue
    const found = source.get(target)
    if (!found) fail(SOURCE, key, `$t(${target}) points at no message`)
    else if (found.plural || reference(found) !== null) fail(SOURCE, key, `$t(${target}) must point at a plain message`)
  }

  for (const locale of LOCALES) {
    const messages = locale === SOURCE ? source : load(locale)
    const categories = new Intl.PluralRules(locale).resolvedOptions().pluralCategories

    for (const key of source.keys()) if (!messages.has(key)) fail(locale, key, 'missing')
    for (const [key, entry] of messages) {
      const expected = source.get(key)
      if (!expected) {
        fail(locale, key, `not in ${SOURCE}.json`)
        continue
      }
      if (entry.plural !== expected.plural) fail(locale, key, expected.plural ? 'must be a plural' : 'must not be a plural')
      if (entry.plural) {
        for (const form of categories)
          if (!OPTIONAL_FORMS.has(form) && !entry.forms.has(form)) fail(locale, key, `missing plural form "${form}"`)
        for (const form of entry.forms.keys())
          if (!categories.includes(form)) fail(locale, key, `plural form "${form}" is not used in ${locale}`)
      }
      if (reference(entry) !== reference(expected))
        fail(locale, key, reference(expected) ? `must be ${expected.forms.get('')}, like ${SOURCE}.json` : `must be a text, like ${SOURCE}.json`)

      const wanted = placeholders(expected)
      const actual = placeholders(entry)
      for (const name of wanted) if (name !== 'count' && !actual.has(name)) fail(locale, key, `missing {{${name}}}`)
      for (const name of actual) if (!wanted.has(name)) fail(locale, key, `unknown {{${name}}}`)

      for (const [form, text] of entry.forms) {
        const at = form ? `${key}_${form}` : key
        if (locale === 'fr') {
          if (/ [:;?!»]|« /.test(text)) fail(locale, at, 'use a non-breaking space (\\u00a0) around : ; ? ! « »')
          if (/'/.test(text)) fail(locale, at, 'use the typographic apostrophe ’')
        }
        if ((locale === 'ja' || locale === 'zh-CN') && /[぀-ヿ㐀-鿿][,:;!?()]/.test(text))
          fail(locale, at, 'use full-width punctuation after CJK text')
        if (locale === SOURCE && !REFERENCE.test(text)) {
          const length = [...visible(text)].length
          if (length > LENGTH_BUDGET) warnings.push(`${SOURCE}.json ${at}: ${length} characters`)
        }
      }
    }

    // The keys of each sentence; the forms of one plural count once.
    const keysOf = new Map()
    for (const [key, entry] of messages) {
      if (reference(entry) !== null) continue
      for (const text of entry.forms.values()) {
        if (!SENTENCE.test(text.trim())) continue
        const keys = keysOf.get(text) ?? new Set()
        keys.add(key)
        keysOf.set(text, keys)
      }
    }
    for (const keys of keysOf.values()) {
      if (keys.size < 2 || SAME_SENTENCE.some((group) => [...keys].every((key) => group.includes(key)))) continue
      fail(locale, [...keys].join(', '), 'the same sentence under several keys: use one key, or point the others at it with $t(key)')
    }
  }

  return { errors, warnings, messages: source.size }
}
