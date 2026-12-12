import type { ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import type { SessionInfo } from '../api/types'
import { useFormat } from '../lib/format'

/** One signed-in device: its name, when it signed in, was last active and expires. `action` sits on the right. */
export function SessionItem({ session, owner, now, action }: { session: SessionInfo; owner?: string; now: number; action?: ReactNode }) {
  const { t } = useTranslation()
  const format = useFormat()
  return (
    <li className="flex flex-wrap items-center gap-x-4 gap-y-2 px-4 py-3">
      <div className="min-w-0 flex-1">
        <p className="flex flex-wrap items-center gap-2 font-medium">
          <span className="truncate">{session.device ?? t('profile.sessions.unknownDevice')}</span>
          {owner && <span className="text-[12px] font-normal text-muted">{owner}</span>}
          {session.current && (
            <span className="rounded-md bg-ok/12 px-2 py-[2px] text-[11px] font-medium text-ok">{t('profile.sessions.thisDevice')}</span>
          )}
        </p>
        <p className="mt-[2px] text-[11px] text-muted">
          {t('profile.sessions.details', {
            created: format.dateTime(session.created_at),
            seen: format.ago(session.last_seen_at, now),
            expires: format.date(session.expires_at),
          })}
        </p>
      </div>
      {action}
    </li>
  )
}
