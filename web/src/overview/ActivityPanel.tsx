import { Link } from '@tanstack/react-router'
import { useTranslation } from 'react-i18next'
import { ActivityRow } from '../activity/ActivityRow'
import { useRecentActivity } from '../api/activity'
import { Panel } from '../components/Panel'
import { useNow } from '../lib/useNow'

/** Entries shown on the overview. */
const SHOWN = 5

export function ActivityPanel() {
  const { t } = useTranslation()
  const { data } = useRecentActivity(SHOWN)
  const now = useNow(30_000)
  return (
    <Panel className="flex flex-col gap-4 px-5 py-5">
      <div className="flex items-center gap-2">
        <h2 className="text-[14px] font-medium">{t('activity.title')}</h2>
        <span className="flex-1" />
        {data && data.entries.length > 0 && (
          <Link to="/activite" className="text-[11px] text-muted transition-colors hover:text-fg">
            {t('activity.viewAll')}
          </Link>
        )}
      </div>
      {!data ? null : data.entries.length === 0 ? (
        <p className="text-muted">{t('activity.empty')}</p>
      ) : (
        <ol className="flex flex-col gap-4">
          {data.entries.map((e) => (
            <ActivityRow key={e.id} entry={e} now={now} />
          ))}
        </ol>
      )}
    </Panel>
  )
}
