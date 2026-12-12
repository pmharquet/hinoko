import { Languages } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { useAuth } from '../api/auth'
import { useUpdateProfile } from '../api/me'
import { LOCALE_NAMES, LOCALES, type Locale, setLocale, storedLocale } from '../i18n'
import { Dropdown } from './Dropdown'

const BROWSER = 'browser'

/**
 * Picks the UI language, or follows the browser's. The choice persists in this
 * browser and, when signed in, on the account so it follows the user.
 */
export function LanguageSelect({ className = '' }: { className?: string }) {
  // Re-renders on language change, so the stored choice below is read again.
  const { t } = useTranslation()
  const { data: auth } = useAuth()
  const save = useUpdateProfile()
  const value: Locale | typeof BROWSER = storedLocale() ?? BROWSER

  return (
    <Dropdown<Locale | typeof BROWSER>
      label={t('language.label')}
      value={value}
      onChange={(v) => {
        const locale = v === BROWSER ? null : v
        setLocale(locale)
        if (auth?.kind === 'user') save.mutate({ locale })
      }}
      options={[
        { value: BROWSER, label: t('language.browserDefault') },
        ...LOCALES.map((l) => ({ value: l, label: LOCALE_NAMES[l] })),
      ]}
      icon={<Languages aria-hidden="true" className="size-[14px] shrink-0" strokeWidth={1.75} />}
      className={className}
    />
  )
}
