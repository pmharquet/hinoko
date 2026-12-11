import { useTranslation } from 'react-i18next'

export function PlaceholderPage({ title, detail }: { title: string; detail?: string }) {
  const { t } = useTranslation()
  return (
    <div className="px-4 py-10 sm:px-6 lg:px-9">
      <h1 className="text-[26px] font-semibold">{title}</h1>
      <p className="mt-1 text-muted">{t('placeholder.soon')}</p>
      {detail && <p className="mt-4 font-medium text-braise">{detail}</p>}
    </div>
  )
}
