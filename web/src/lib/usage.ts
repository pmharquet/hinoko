import type { MetricRange } from '../api/types'

/** Periods of the usage charts. */
export const USAGE_RANGES: MetricRange[] = ['1h', '24h', '7d']
/** Slots of each period: two reports a slot at least, which the hub also enforces. */
export const USAGE_BUCKETS: Record<MetricRange, number> = { '1h': 30, '6h': 36, '24h': 72, '7d': 84 }

/** The top of a chart's axis: four equal steps, each the smallest round figure (1, 2 or 5 times a power of ten) that reaches `value`, or `least`. */
export function axisMax(value: number, least: number): number {
  const step = Math.max(value, least) / 4
  const power = 10 ** Math.floor(Math.log10(step))
  const round = [1, 2, 5, 10].find((s) => s * power >= step * (1 - 1e-9)) ?? 10
  return 4 * round * power
}
