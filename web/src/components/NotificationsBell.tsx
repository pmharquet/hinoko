import { Link } from '@tanstack/react-router'
import { Bell } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { ActivityRow } from '../activity/ActivityRow'
import { AlertRow } from '../alerts/AlertRow'
import { useMarkActivitySeen, useRecentActivity, useUnreadActivity } from '../api/activity'
import { useAlerts } from '../api/alerts'
import { useNow } from '../lib/useNow'
import { LoadState } from './LoadState'

/** Entries listed in the popover. */
const SHOWN = 8

/** The top bar's bell: the open alerts, then the latest journal entries, with a dot while some are unread. */
export function NotificationsBell() {
  const { t } = useTranslation()
  const [open, setOpen] = useState(false)
  const root = useRef<HTMLDivElement>(null)
  const { data: unread = 0 } = useUnreadActivity()
  const recent = useRecentActivity(SHOWN)
  const alertsQuery = useAlerts()
  const alerts = alertsQuery.data
  const markSeen = useMarkActivitySeen()
  const now = useNow(30_000)

  useEffect(() => {
    if (!open) return
    const close = (e: Event) => {
      if (e instanceof KeyboardEvent ? e.key === 'Escape' : !root.current?.contains(e.target as Node)) setOpen(false)
    }
    document.addEventListener('pointerdown', close)
    document.addEventListener('keydown', close)
    return () => {
      document.removeEventListener('pointerdown', close)
      document.removeEventListener('keydown', close)
    }
  }, [open])

  const entries = recent.data?.entries
  return (
    <div ref={root} className="relative ml-2 sm:ml-4">
      <button
        type="button"
        aria-label={unread > 0 ? t('activity.bellUnread', { count: unread }) : t('shell.notifications')}
        aria-expanded={open}
        aria-haspopup="dialog"
        onClick={() => setOpen((o) => !o)}
        className="relative grid size-6 place-items-center text-muted hover:text-fg"
      >
        <Bell className="size-4" strokeWidth={1.75} />
        {unread > 0 && <span aria-hidden className="absolute top-[1px] right-[1px] size-[7px] rounded-full bg-braise ring-2 ring-bg" />}
      </button>
      {open && (
        <div
          role="dialog"
          aria-label={t('shell.notifications')}
          className="absolute top-full right-[-48px] z-30 mt-3 flex max-h-[min(70vh,520px)] w-[min(360px,calc(100vw-24px))] flex-col rounded-lg border border-line bg-panel shadow-2xl sm:right-0"
        >
          <div className="flex items-center gap-2 border-b border-line px-4 py-3">
            <h2 className="text-[13px] font-medium">{t('shell.notifications')}</h2>
            <span className="flex-1" />
            <button
              type="button"
              disabled={unread === 0 || markSeen.isPending}
              onClick={() => markSeen.mutate()}
              className="text-[11px] text-muted transition-colors hover:text-fg disabled:cursor-default disabled:opacity-50 disabled:hover:text-muted"
            >
              {t('activity.markAllRead')}
            </button>
          </div>
          <div className="min-h-0 overflow-y-auto px-4 py-4">
            {(alerts ? alerts.length > 0 : alertsQuery.isError) && (
              <section aria-labelledby="bell-alerts" className="mb-4 flex flex-col gap-3 border-b border-line pb-4">
                <h3 id="bell-alerts" className="text-[11px] font-medium text-muted">
                  {alerts ? t('alerts.openCount', { count: alerts.length }) : t('alerts.title')}
                </h3>
                {alerts ? (
                  <ul className="flex flex-col gap-4">
                    {alerts.map((a) => (
                      <AlertRow key={a.id} alert={a} now={now} onNavigate={() => setOpen(false)} />
                    ))}
                  </ul>
                ) : (
                  <LoadState query={alertsQuery} />
                )}
              </section>
            )}
            {!entries ? (
              <LoadState query={recent} />
            ) : entries.length === 0 ? (
              <p className="text-muted">{t('activity.empty')}</p>
            ) : (
              <ol className="flex flex-col gap-4">
                {entries.map((e, i) => (
                  <ActivityRow key={e.id} entry={e} now={now} unread={i < unread} />
                ))}
              </ol>
            )}
          </div>
          <Link to="/activite" onClick={() => setOpen(false)} className="border-t border-line px-4 py-3 text-center text-[11px] text-muted transition-colors hover:text-fg">
            {t('activity.viewAll')}
          </Link>
        </div>
      )}
    </div>
  )
}
