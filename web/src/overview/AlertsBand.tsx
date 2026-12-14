import { useTranslation } from 'react-i18next'
import { AlertRow } from '../alerts/AlertRow'
import type { Alert } from '../api/types'
import { Panel } from '../components/Panel'
import { useNow } from '../lib/useNow'

/** The open alerts, the most severe first. */
export function AlertsBand({ alerts }: { alerts: Alert[] }) {
  const { t } = useTranslation()
  const now = useNow(30_000)
  return (
    <Panel aria-labelledby="open-alerts" className="flex flex-col gap-4 px-5 py-4">
      <h2 id="open-alerts" className="flex items-center gap-2 text-[14px] font-medium">
        {t('alerts.title')}
        <span className="text-[11px] font-normal text-muted">{alerts.length}</span>
      </h2>
      <ul className="grid grid-cols-1 gap-x-8 gap-y-4 lg:grid-cols-2">
        {alerts.map((a) => (
          <AlertRow key={a.id} alert={a} now={now} />
        ))}
      </ul>
    </Panel>
  )
}
