import { Languages } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { LOCALE_NAMES, LOCALES, type Locale, setLocale, storedLocale } from '../i18n'
import { Dropdown } from './Dropdown'

const BROWSER = 'browser'

/** Picks the UI language, or follows the browser's; the choice persists in this browser. */
export function LanguageSelect({ className = '' }: { className?: string }) {
  // Re-renders on language change, so the stored choice below is read again.
  const { t } = useTranslation()
  const value: Locale | typeof BROWSER = storedLocale() ?? BROWSER

  return (
    <Dropdown<Locale | typeof BROWSER>
      label={t('language.label')}
      value={value}
      onChange={(v) => setLocale(v === BROWSER ? null : v)}
      options={[
        { value: BROWSER, label: t('language.browserDefault') },
        ...LOCALES.map((l) => ({ value: l, label: LOCALE_NAMES[l] })),
      ]}
      icon={<Languages aria-hidden="true" className="size-[14px] shrink-0" strokeWidth={1.75} />}
      className={className}
    />
  )
}
