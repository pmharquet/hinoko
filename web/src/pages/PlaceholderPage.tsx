import { useTranslation } from 'react-i18next'

export function PlaceholderPage({ title }: { title: string }) {
  const { t } = useTranslation()
  return (
    <div className="px-4 py-10 sm:px-6 lg:px-9">
      <h1 className="text-[26px] font-semibold">{title}</h1>
      <p className="mt-1 text-muted">{t('shell.notFoundHint')}</p>
    </div>
  )
}
