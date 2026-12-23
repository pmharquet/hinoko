import type { MetricPoint, MetricRange } from '../api/types'

export const RANGE_MS: Record<MetricRange, number> = {
  '1h': 3_600_000,
  '6h': 21_600_000,
  '24h': 86_400_000,
  '7d': 604_800_000,
}

export interface Slot<T = MetricPoint> {
  /** Start of the slot. */
  ts: number
  point: T | null
}

/**
 * Spreads points over `count` equal slots ending at `until`, so charts always
 * show the whole period; slots without a measurement have `point: null`.
 * `until` is on the clock that dates the points, as the hub gives it for what
 * a server dates; by default, now.
 */
export function toSlots<T extends { ts: string } = MetricPoint>(points: T[], range: MetricRange, count: number, until?: string): Slot<T>[] {
  const span = RANGE_MS[range]
  const step = span / count
  const start = (until ? Date.parse(until) : Date.now()) - span
  const slots: Slot<T>[] = Array.from({ length: count }, (_, i) => ({ ts: start + i * step, point: null }))
  for (const p of points) {
    // Points are stamped with their bucket start; use the bucket middle so a
    // slightly different clock or end does not shift them by one slot.
    const i = Math.floor((Date.parse(p.ts) + step / 2 - start) / step)
    slots[Math.min(count - 1, Math.max(0, i))].point = p
  }
  return slots
}
