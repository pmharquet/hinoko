const GB = 1024 ** 3
const MB = 1024 ** 2

export const percent = (part: number, total: number) => (total > 0 ? (part / total) * 100 : 0)

export const oneDecimal = (n: number) => n.toFixed(1)

export const toGb = (bytes: number) => bytes / GB

export const toMbPerSec = (bytes: number) => bytes / MB

/** "24 j 16 h 32 min" */
export function formatUptime(seconds: number) {
  const days = Math.floor(seconds / 86_400)
  const hours = Math.floor((seconds % 86_400) / 3_600)
  const minutes = Math.floor((seconds % 3_600) / 60)
  return days > 0 ? `${days} j ${hours} h ${minutes} min` : `${hours} h ${minutes} min`
}

/** "il y a 5 s", "il y a 3 min" */
export function formatAgo(iso: string, now: number) {
  const s = Math.max(0, Math.round((now - Date.parse(iso)) / 1000))
  if (s < 60) return `il y a ${s} s`
  if (s < 3_600) return `il y a ${Math.floor(s / 60)} min`
  if (s < 86_400) return `il y a ${Math.floor(s / 3_600)} h`
  return `il y a ${Math.floor(s / 86_400)} j`
}

export function greeting(date = new Date()) {
  const h = date.getHours()
  return h >= 18 || h < 5 ? 'Bonsoir' : 'Bonjour'
}

export function formatClock(iso: string, withDay: boolean) {
  const d = new Date(iso)
  return withDay
    ? d.toLocaleDateString('fr-FR', { weekday: 'short', day: 'numeric' })
    : d.toLocaleTimeString('fr-FR', { hour: '2-digit', minute: '2-digit' })
}
