import i18n from 'i18next'
import { initReactI18next } from 'react-i18next'
import en from '../locales/en.json'

// `en` is bundled (it is the fallback and the source of the message types); every other locale is its own chunk,
// fetched when it is the active one.
const loaders = import.meta.glob<Messages>(['../locales/*.json', '!../locales/en.json'], { import: 'default' })

type Messages = typeof en

/** Locales of the UI; `en` is the fallback. */
export const LOCALES = ['en', 'fr', 'zh-CN', 'pt-BR', 'es', 'de', 'ja'] as const
export type Locale = (typeof LOCALES)[number]

/** Each language's name in that language: the same in every locale. */
export const LOCALE_NAMES: Record<Locale, string> = {
  en: 'English',
  fr: 'Français',
  'zh-CN': '简体中文',
  'pt-BR': 'Português (Brasil)',
  es: 'Español',
  de: 'Deutsch',
  ja: '日本語',
}

const STORAGE_KEY = 'hinoko:locale'

export const isLocale = (value: unknown): value is Locale => LOCALES.includes(value as Locale)

/** First supported locale among BCP 47 tags (exact match, then same language), else `en`. */
export function matchLocale(tags: readonly string[]): Locale {
  for (const tag of tags) {
    const lower = tag.toLowerCase()
    const exact = LOCALES.find((l) => l.toLowerCase() === lower)
    if (exact) return exact
    const language = lower.split('-')[0]
    const sameLanguage = LOCALES.find((l) => l.toLowerCase().split('-')[0] === language)
    if (sameLanguage) return sameLanguage
  }
  return 'en'
}

export const browserLocale = () => matchLocale(navigator.languages?.length ? navigator.languages : [navigator.language])

/** The language picked in this browser, or `null` to follow the browser. */
export function storedLocale(): Locale | null {
  try {
    const value = localStorage.getItem(STORAGE_KEY)
    return isLocale(value) ? value : null
  } catch {
    return null
  }
}

/** Fetches the messages of a locale, once; `en` is always there. */
async function loadMessages(locale: Locale) {
  if (i18n.hasResourceBundle(locale, 'translation')) return
  const load = loaders[`../locales/${locale}.json`]
  if (load) i18n.addResourceBundle(locale, 'translation', await load(), true, true)
}

let latest: Locale | null = null

/** Loads a locale then makes it the active one; a later call wins over one still loading. */
async function activate(locale: Locale) {
  latest = locale
  try {
    await loadMessages(locale)
  } catch {
    // Offline or a stale deploy: stay on the current language (English for missing messages).
    return
  }
  if (latest === locale) await i18n.changeLanguage(locale)
}

/** Switches the UI language and remembers it in this browser; `null` follows the browser again. */
export function setLocale(locale: Locale | null) {
  try {
    if (locale) localStorage.setItem(STORAGE_KEY, locale)
    else localStorage.removeItem(STORAGE_KEY)
  } catch {
    // Private mode: the choice lasts until the page is reloaded.
  }
  void activate(locale ?? browserLocale())
}

// Registered before `init`, which emits the first change.
i18n.on('languageChanged', (lng) => {
  document.documentElement.lang = lng
  document.querySelector('meta[name="description"]')?.setAttribute('content', i18n.t('meta.description'))
})

void i18n.use(initReactI18next).init({
  resources: { en: { translation: en } },
  lng: 'en',
  fallbackLng: 'en',
  supportedLngs: LOCALES,
  load: 'currentOnly',
  // `en` is bundled: initialise synchronously.
  initAsync: false,
  // React already escapes what it renders.
  interpolation: { escapeValue: false },
})

/** Resolves once the starting locale is active. */
export const i18nReady = activate(storedLocale() ?? browserLocale())

export default i18n
