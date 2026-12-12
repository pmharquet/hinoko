import i18n from 'i18next'
import { initReactI18next } from 'react-i18next'
import de from '../locales/de.json'
import en from '../locales/en.json'
import es from '../locales/es.json'
import fr from '../locales/fr.json'
import ja from '../locales/ja.json'
import ptBR from '../locales/pt-BR.json'
import zhCN from '../locales/zh-CN.json'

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

/** Switches the UI language and remembers it in this browser; `null` follows the browser again. */
export function setLocale(locale: Locale | null) {
  try {
    if (locale) localStorage.setItem(STORAGE_KEY, locale)
    else localStorage.removeItem(STORAGE_KEY)
  } catch {
    // Private mode: the choice lasts until the page is reloaded.
  }
  void i18n.changeLanguage(locale ?? browserLocale())
}

// Registered before `init`, which emits the first change.
i18n.on('languageChanged', (lng) => {
  document.documentElement.lang = lng
  document.querySelector('meta[name="description"]')?.setAttribute('content', i18n.t('meta.description'))
})

void i18n.use(initReactI18next).init({
  resources: {
    en: { translation: en },
    fr: { translation: fr },
    'zh-CN': { translation: zhCN },
    'pt-BR': { translation: ptBR },
    es: { translation: es },
    de: { translation: de },
    ja: { translation: ja },
  },
  lng: storedLocale() ?? browserLocale(),
  fallbackLng: 'en',
  supportedLngs: LOCALES,
  load: 'currentOnly',
  // Resources are bundled: initialise synchronously, so the first render is translated.
  initAsync: false,
  // React already escapes what it renders.
  interpolation: { escapeValue: false },
})

export default i18n
