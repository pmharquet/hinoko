import { useMemo } from 'react'
import { useTranslation } from 'react-i18next'

const GB = 1024 ** 3
const MB = 1024 ** 2

export const percent = (part: number, total: number) => (total > 0 ? (part / total) * 100 : 0)

export const toGb = (bytes: number) => bytes / GB

export const toMbPerSec = (bytes: number) => bytes / MB

/** Formatters bound to the active locale; components using them re-render when it changes. */
export function useFormat() {
  const { t, i18n } = useTranslation()
  const locale = i18n.resolvedLanguage ?? 'en'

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
    const mbPerSec = new Intl.NumberFormat(locale, {
      style: 'unit',
      unit: 'megabyte-per-second',
      minimumFractionDigits: 1,
      maximumFractionDigits: 1,
    })
    const relative = new Intl.RelativeTimeFormat(locale, { style: 'short', numeric: 'always' })
    const time = new Intl.DateTimeFormat(locale, { hour: '2-digit', minute: '2-digit' })
    const day = new Intl.DateTimeFormat(locale, { weekday: 'short', day: 'numeric' })
    const date = new Intl.DateTimeFormat(locale, { dateStyle: 'long' })
    const dateTime = new Intl.DateTimeFormat(locale, { dateStyle: 'medium', timeStyle: 'short' })

    return {
      /** "12.3" */
      oneDecimal: (n: number) => oneDecimal.format(n),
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
      /** "5 sec. ago", "il y a 3 min"… */
      ago: (iso: string, now: number) => {
        const s = Math.max(0, Math.round((now - Date.parse(iso)) / 1000))
        if (s < 60) return relative.format(-s, 'second')
        if (s < 3_600) return relative.format(-Math.floor(s / 60), 'minute')
        if (s < 86_400) return relative.format(-Math.floor(s / 3_600), 'hour')
        return relative.format(-Math.floor(s / 86_400), 'day')
      },
      /** "December 11, 2026" */
      date: (iso: string) => date.format(new Date(iso)),
      /** "Dec 11, 2026, 3:08 PM" */
      dateTime: (iso: string) => dateTime.format(new Date(iso)),
      /** A chart tick: the time, or the day for long periods. */
      clock: (iso: string, withDay: boolean) => (withDay ? day : time).format(new Date(iso)),
      greeting: (name: string, date = new Date()) => {
        const h = date.getHours()
        return h >= 18 || h < 5 ? t('overview.greetingEvening', { name }) : t('overview.greetingDay', { name })
      },
    }
  }, [locale, t])
}
