import { useTranslation } from 'react-i18next'
import { Panel } from '../components/Panel'

export function ActivityPanel() {
  const { t } = useTranslation()
  return (
    <Panel className="flex flex-col gap-3 px-5 py-5">
      <h2 className="text-[14px] font-medium">{t('activity.title')}</h2>
      <p className="text-muted">{t('activity.empty')}</p>
      <p className="text-[11px] text-muted/70">{t('activity.soon')}</p>
    </Panel>
  )
}
