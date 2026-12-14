import { useMemo } from 'react'
import { useTranslation } from 'react-i18next'
import { useAuth } from '../api/auth'
import type { Preferences } from '../api/types'

const GB = 1024 ** 3
const MB = 1024 ** 2

export const percent = (part: number, total: number) => (total > 0 ? (part / total) * 100 : 0)

export const toGb = (bytes: number) => bytes / GB

export const toMbPerSec = (bytes: number) => bytes / MB

const HOUR_CYCLE = { h12: 'h12', h24: 'h23' } as const

const BYTE_UNITS = ['byte', 'kilobyte', 'megabyte', 'gigabyte', 'terabyte'] as const
const byteFormatters = new Map<string, (bytes: number) => string>()

/** Sizes in powers of 1024, like the rest of the UI: "512 kB", "2.4 GB", "2,4 Go"… */
export function formatBytes(bytes: number, locale: string): string {
  let format = byteFormatters.get(locale)
  if (!format) {
    const units = BYTE_UNITS.map((unit) => [0, 1].map((digits) => new Intl.NumberFormat(locale, { style: 'unit', unit, maximumFractionDigits: digits })))
    format = (n: number) => {
      let unit = 0
      while (n >= 1024 && unit < BYTE_UNITS.length - 1) {
        n /= 1024
        unit++
      }
      return units[unit][unit > 0 && n < 10 ? 1 : 0].format(n)
    }
    byteFormatters.set(locale, format)
  }
  return format(bytes)
}

/** A Monday, to name weekdays and times of day (in UTC: no shift). */
const MONDAY = Date.UTC(2026, 0, 5)

/**
 * Date and time formatters for a locale and the account's display preferences
 * (time zone, date order, 12/24-hour clock); without them, the browser's time
 * zone and the language's formats. Timestamps come from the hub in UTC.
 */
export function dateTimeFormats(locale: string, prefs: Omit<Preferences, 'locale'> | null) {
  const timeZone = prefs?.time_zone ?? undefined
  const hourCycle = prefs?.time_format ? HOUR_CYCLE[prefs.time_format] : undefined
  const order = prefs?.date_format ?? null

  const time = new Intl.DateTimeFormat(locale, { hour: 'numeric', minute: '2-digit', hourCycle, timeZone })
  const seconds = new Intl.DateTimeFormat(locale, { hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle, timeZone })
  const day = new Intl.DateTimeFormat(locale, { weekday: 'short', day: 'numeric', timeZone })
  const long = new Intl.DateTimeFormat(locale, { dateStyle: 'long', timeZone })
  const withTime = new Intl.DateTimeFormat(locale, { dateStyle: 'medium', timeStyle: 'short', hourCycle, timeZone })
  const numeric = new Intl.DateTimeFormat('en', { year: 'numeric', month: '2-digit', day: '2-digit', timeZone })
  const hour = new Intl.DateTimeFormat('en', { hour: 'numeric', hourCycle: 'h23', timeZone })
  const clockTime = new Intl.DateTimeFormat(locale, { hour: 'numeric', minute: '2-digit', hourCycle, timeZone: 'UTC' })
  const weekdayName = new Intl.DateTimeFormat(locale, { weekday: 'long', timeZone: 'UTC' })
  const zoneParts = new Intl.DateTimeFormat('en-US', { year: 'numeric', month: 'numeric', day: 'numeric', hour: 'numeric', minute: 'numeric', hourCycle: 'h23', timeZone })

  /** The date in the chosen order: "31/01/2026", "01/31/2026", "2026-01-31". */
  const ordered = (d: Date) => {
    const parts = numeric.formatToParts(d)
    const get = (type: Intl.DateTimeFormatPartTypes) => parts.find((p) => p.type === type)?.value ?? ''
    const [y, m, dd] = [get('year'), get('month'), get('day')]
    if (order === 'mdy') return `${m}/${dd}/${y}`
    if (order === 'ymd') return `${y}-${m}-${dd}`
    return `${dd}/${m}/${y}`
  }

  return {
    /** "December 11, 2026", or "11/12/2026" with a chosen order. */
    date: (d: Date) => (order ? ordered(d) : long.format(d)),
    /** "Dec 11, 2026, 3:08 PM", or "11/12/2026 15:08" with a chosen order. */
    dateTime: (d: Date) => (order ? `${ordered(d)} ${time.format(d)}` : withTime.format(d)),
    /** "15:08", "3:08 PM" */
    time: (d: Date) => time.format(d),
    /** "15:08:42", "03:08:42 PM" */
    seconds: (d: Date) => seconds.format(d),
    /** "Fri 11", for chart ticks over long periods. */
    day: (d: Date) => day.format(d),
    /** Hour of the day (0–23) in the chosen time zone. */
    hour: (d: Date) => Number(hour.format(d)) % 24,
    /** A time of day given in minutes after midnight, as is: "03:30", "3:30 AM". */
    timeOfDay: (minute: number) => clockTime.format(MONDAY + minute * 60_000),
    /** A day of the week, 0 being Monday: "Monday", "lundi"… */
    weekday: (index: number) => weekdayName.format(MONDAY + index * 86_400_000),
    /** How many minutes the chosen time zone is ahead of UTC at `d`. */
    zoneOffset: (d: Date) => {
      const p = Object.fromEntries(zoneParts.formatToParts(d).map((x) => [x.type, Number(x.value)]))
      const local = Date.UTC(p.year, p.month - 1, p.day, p.hour % 24, p.minute)
      // Both to the minute: the parts drop the seconds.
      return Math.round((local - Math.floor(d.getTime() / 60_000) * 60_000) / 60_000)
    },
  }
}

/** The display preferences of the signed-in user, `null` when signed out. */
export function usePreferences(): Preferences | null {
  const { data } = useAuth()
  return data?.kind === 'user' ? data.preferences : null
}

/**
 * Formatters bound to the active locale and the account's display preferences;
 * components using them re-render when either changes.
 */
export function useFormat() {
  const { t, i18n } = useTranslation()
  const locale = i18n.resolvedLanguage ?? 'en'
  const prefs = usePreferences()

  return useMemo(() => {
    const oneDecimal = new Intl.NumberFormat(locale, { minimumFractionDigits: 1, maximumFractionDigits: 1 })
    const percentFormats = [0, 1].map((digits) => ({
      plain: new Intl.NumberFormat(locale, { style: 'percent', minimumFractionDigits: digits, maximumFractionDigits: digits }),
      signed: new Intl.NumberFormat(locale, {
        style: 'percent',
        minimumFractionDigits: digits,
        maximumFractionDigits: digits,
        signDisplay: 'exceptZero',
      }),
    }))
    const gigabytes = new Intl.NumberFormat(locale, { style: 'unit', unit: 'gigabyte', maximumFractionDigits: 0 })
    const compact = new Intl.NumberFormat(locale, { notation: 'compact', maximumFractionDigits: 1 })
    const integer = new Intl.NumberFormat(locale, { maximumFractionDigits: 0 })
    const regions = new Intl.DisplayNames(locale, { type: 'region', fallback: 'code' })
    const mbPerSec = new Intl.NumberFormat(locale, {
      style: 'unit',
      unit: 'megabyte-per-second',
      minimumFractionDigits: 1,
      maximumFractionDigits: 1,
    })
    const relative = new Intl.RelativeTimeFormat(locale, { style: 'short', numeric: 'always' })
    const list = new Intl.ListFormat(locale, { style: 'long', type: 'conjunction' })
    const dates = dateTimeFormats(locale, prefs)

    return {
      /** "12.3" */
      oneDecimal: (n: number) => oneDecimal.format(n),
      /** A large count, short: "6.5M", "650万"… */
      compact: (n: number) => compact.format(n),
      /** A whole number with its separators: "12,345", "12 345"… */
      integer: (n: number) => integer.format(n),
      /** A country from its ISO 3166-1 code: "France", "フランス"…; the code when unknown. */
      region: (code: string) => {
        try {
          return regions.of(code) ?? code
        } catch {
          return code
        }
      },
      /** `value` is out of 100: "12 %", "+1.5%"… */
      percent: (value: number, digits: 0 | 1 = 0, signed = false) =>
        percentFormats[digits][signed ? 'signed' : 'plain'].format(value / 100),
      /** Whole gigabytes, with the unit: "16 GB", "16 Go"… */
      gigabytes: (bytes: number) => gigabytes.format(toGb(bytes)),
      /** "1.5 MB/s" */
      mbPerSec: (bytes: number) => mbPerSec.format(toMbPerSec(bytes)),
      /** The unit alone, shown next to a big number: "MB/s", "Mo/s"… */
      mbPerSecUnit: mbPerSec
        .formatToParts(1)
        .filter((p) => p.type === 'unit')
        .map((p) => p.value)
        .join(''),
      /** "24 d 16 h 32 min" */
      uptime: (seconds: number) => {
        const days = Math.floor(seconds / 86_400)
        const hours = Math.floor((seconds % 86_400) / 3_600)
        const minutes = Math.floor((seconds % 3_600) / 60)
        return days > 0 ? t('format.uptimeDays', { days, hours, minutes }) : t('format.uptimeHours', { hours, minutes })
      },
      /** "5 sec. ago", "il y a 3 min", "2 yr. ago"… */
      ago: (iso: string, now: number) => {
        const s = Math.max(0, Math.round((now - Date.parse(iso)) / 1000))
        if (s < 60) return relative.format(-s, 'second')
        if (s < 3_600) return relative.format(-Math.floor(s / 60), 'minute')
        if (s < 86_400) return relative.format(-Math.floor(s / 3_600), 'hour')
        if (s < 30 * 86_400) return relative.format(-Math.floor(s / 86_400), 'day')
        if (s < 365 * 86_400) return relative.format(-Math.floor(s / (30 * 86_400)), 'month')
        return relative.format(-Math.floor(s / (365 * 86_400)), 'year')
      },
      /** "December 11, 2026" */
      date: (iso: string | number) => dates.date(new Date(iso)),
      /** "Dec 11, 2026, 3:08 PM" */
      dateTime: (iso: string | number) => dates.dateTime(new Date(iso)),
      /** "chat, wiki and docs", "chat、wiki、docs"… */
      list: (items: string[]) => list.format(items),
      /** "2.4 GB", "512 kB"… */
      bytes: (bytes: number) => formatBytes(bytes, locale),
      /** A time of day given in minutes after midnight: "03:30", "3:30 AM". */
      timeOfDay: dates.timeOfDay,
      /** A day of the week, 0 being Monday: "Monday", "lundi"… */
      weekday: dates.weekday,
      /** How many minutes the account's time zone is ahead of UTC at `iso` (now by default). */
      zoneOffset: (iso?: string) => dates.zoneOffset(iso ? new Date(iso) : new Date()),
      /** A log line's time: "15:08:42". */
      logTime: (iso: string) => dates.seconds(new Date(iso)),
      /** A chart tick: the time, or the day for long periods. */
      clock: (iso: string, withDay: boolean) => (withDay ? dates.day : dates.time)(new Date(iso)),
      greeting: (name: string, date = new Date()) => {
        const h = dates.hour(date)
        return h >= 18 || h < 5 ? t('overview.greetingEvening', { name }) : t('overview.greetingDay', { name })
      },
    }
  }, [locale, prefs, t])
}
