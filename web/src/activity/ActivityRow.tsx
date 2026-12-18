import { useTranslation } from 'react-i18next'
import type { ActivityEntry } from '../api/types'
import { useFormat } from '../lib/format'
import type { Tone } from '../lib/tones'
import { ACTIVITY_KINDS, subject } from './kinds'

const TONE_ICON: Record<Tone, string> = {
  ok: 'bg-ok/12 text-ok',
  veille: 'bg-veille/12 text-veille',
  encours: 'bg-encours/12 text-encours',
  surveiller: 'bg-surveiller/12 text-surveiller',
  attention: 'bg-attention/12 text-attention',
  panne: 'bg-panne/12 text-panne',
  braise: 'bg-braise/12 text-braise',
}

/** One journal entry: tone icon, title, "server / project · detail", and how long ago. */
export function ActivityRow({ entry, now, unread, id }: { entry: ActivityEntry; now: number; unread?: boolean; id?: string }) {
  const { t } = useTranslation()
  const format = useFormat()
  const { icon: Icon, tone, detail } = ACTIVITY_KINDS[entry.kind]
  const line = [subject(entry), detail?.(entry, t)].filter(Boolean).join(' · ')
  return (
    <li id={id} className="flex scroll-mt-20 items-start gap-3 rounded-sm target:bg-braise/15">
      <span className={`mt-[1px] grid size-7 shrink-0 place-items-center rounded-md ${TONE_ICON[tone]}`}>
        <Icon className="size-[14px]" strokeWidth={1.75} />
      </span>
      <div className="min-w-0 flex-1">
        <p className="flex items-center gap-2 truncate font-medium">
          {t(`activity.kinds.${entry.kind}`)}
          {unread && (
            <>
              <span aria-hidden className="size-[6px] shrink-0 rounded-full bg-braise" />
              <span className="sr-only">{t('activity.unread')}</span>
            </>
          )}
        </p>
        {line && <p className="truncate text-[11px] text-muted">{line}</p>}
      </div>
      <time dateTime={entry.at} title={format.dateTime(entry.at)} className="shrink-0 pt-[2px] text-[11px] whitespace-nowrap text-muted">
        {format.ago(entry.at, now)}
      </time>
    </li>
  )
}
