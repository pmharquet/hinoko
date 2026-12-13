import type { BackupFrequency } from '../api/types'

const DAY = 24 * 60
const WEEK = 7 * DAY

/** A time in the week: a day (0 being Monday) and minutes after midnight. */
export interface Slot {
  weekday: number
  minute: number
}

/**
 * Moves a slot by `offset` minutes, across days and weeks: from UTC to a time
 * zone `offset` minutes ahead with a positive offset, back with a negative one.
 * Schedules are stored in UTC; a daily one ignores the day.
 */
export function shiftSlot(slot: Slot, offset: number): Slot {
  const at = (((slot.weekday * DAY + slot.minute + offset) % WEEK) + WEEK) % WEEK
  return { weekday: Math.floor(at / DAY), minute: at % DAY }
}

/** The schedule a project has without one saved: backups by hand only. */
export const NO_SCHEDULE = { frequency: 'off' as BackupFrequency, minute: 3 * 60, weekday: 0, keep: 7 }

/** Times offered in the schedule: every half hour. */
export const HALF_HOURS = Array.from({ length: 48 }, (_, i) => i * 30)
