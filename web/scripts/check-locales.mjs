// Checks the message files of src/locales (see locales.mjs for what is
// checked). Run by `npm run check:locales` (and in CI): problems fail,
// messages over the length budget are listed as warnings.
import { readFileSync } from 'node:fs'
import { LENGTH_BUDGET, LOCALES, SOURCE, checkLocales } from './locales.mjs'

const files = Object.fromEntries(
  LOCALES.map((locale) => [locale, JSON.parse(readFileSync(new URL(`../src/locales/${locale}.json`, import.meta.url), 'utf8'))]),
)
const { errors, warnings, messages } = checkLocales(files)

if (warnings.length) {
  console.warn(
    `${warnings.length} message(s) of ${SOURCE}.json over ${LENGTH_BUDGET} characters: keep it to one short sentence, details go to the docs.\n` +
      warnings.map((w) => `  ${w}`).join('\n'),
  )
}
if (errors.length) {
  console.error(`${errors.length} problem(s) in the message files:\n${errors.map((e) => `  ${e}`).join('\n')}`)
  process.exit(1)
}
console.log(`Message files OK (${LOCALES.length} locales, ${messages} messages).`)
