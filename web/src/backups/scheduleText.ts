import { useTranslation } from 'react-i18next'
import type { HubBackupSchedule } from '../api/types'
import { useFormat } from '../lib/format'
import { shiftSlot } from '../lib/schedule'

/** A schedule in a few words, in the account's time zone: "Every day at 03:00". */
export function useScheduleText() {
  const { t } = useTranslation()
  const format = useFormat()
  return (schedule: HubBackupSchedule | undefined) => {
    if (!schedule || schedule.frequency === 'off') return t('backups.summary.off')
    const local = shiftSlot(schedule, format.zoneOffset(schedule.next_run ?? undefined))
    const time = format.timeOfDay(local.minute)
    return schedule.frequency === 'daily'
      ? t('backups.summary.daily', { time, count: schedule.keep })
      : t('backups.summary.weekly', { day: format.weekday(local.weekday), time, count: schedule.keep })
  }
}
