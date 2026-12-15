import { useTranslation } from 'react-i18next'

const TICKS = 7

/** A slot of a stacked chart: a value per series, none without a measure. */
export interface Stack {
  ts: number
  values: number[] | null
}

/** A series of a chart: its name and colour. */
export interface Series {
  key: string
  name: string
  color: string
}

/** The y of `value` in a chart 100 high whose top is `max`. */
const yOf = (value: number, max: number) => 100 - Math.min(100, (value / max) * 100)

/** The outline of series `k` over the runs of slots with a measure, as steps. */
function areaPath(sums: (number[] | null)[], k: number, max: number): string {
  const bottom = (s: number[]) => (k === 0 ? 0 : s[k - 1])
  let d = ''
  for (let i = 0; i < sums.length; i++) {
    if (!sums[i]) continue
    let j = i
    while (j + 1 < sums.length && sums[j + 1]) j++
    d += `M${i} ${yOf(bottom(sums[i]!), max)}`
    for (let x = i; x <= j; x++) d += `L${x} ${yOf(sums[x]![k], max)}H${x + 1}`
    for (let x = j; x >= i; x--) d += `L${x + 1} ${yOf(bottom(sums[x]!), max)}H${x}`
    d += 'Z'
    i = j
  }
  return d
}

/**
 * Series stacked on top of each other over a period, as steps: the first at
 * the bottom. `axis` labels the full height down to zero; a slot's tooltip
 * gives each series with `reading`.
 */
export function StackedArea({
  stacks,
  series,
  max,
  axis,
  label,
  reading,
  empty,
}: {
  stacks: Stack[]
  series: Series[]
  max: number
  axis: string[]
  label: (ts: number) => string
  reading: (value: number) => string
  empty?: string
}) {
  const { t } = useTranslation()
  const n = stacks.length
  const sums = stacks.map((s) => {
    if (!s.values) return null
    let sum = 0
    return s.values.map((v) => (sum += Math.max(0, v)))
  })
  const ticks = Array.from({ length: TICKS }, (_, i) => stacks[Math.round((i * (n - 1)) / (TICKS - 1))]?.ts ?? 0)
  const tooltip = (stack: Stack) =>
    stack.values
      ? [label(stack.ts), ...series.flatMap((s, k) => (stack.values![k] > 0 ? [`${s.name} · ${reading(stack.values![k])}`] : []))].join('\n')
      : `${label(stack.ts)} · ${t('chart.noData')}`

  return (
    <div className="flex gap-4">
      <div className="flex h-[150px] flex-col justify-between text-right text-[11px] text-muted">
        {axis.map((value, i) => (
          <span key={i} className="leading-none whitespace-nowrap">
            {value}
          </span>
        ))}
      </div>
      <div className="flex min-w-0 flex-1 flex-col gap-4">
        <div className="relative h-[150px]">
          <svg viewBox={`0 0 ${n} 100`} preserveAspectRatio="none" className="absolute inset-0 size-full" role="img" aria-label={series.map((s) => s.name).join(', ')}>
            {[25, 50, 75].map((y) => (
              <line key={y} x1={0} x2={n} y1={y} y2={y} stroke="#2a2430" strokeWidth={1} vectorEffect="non-scaling-stroke" />
            ))}
            {series.map((s, k) => (
              <path key={s.key} d={areaPath(sums, k, max)} fill={s.color} fillOpacity={0.85} />
            ))}
            {stacks.map((stack, i) =>
              stack.values ? null : <rect key={`gap-${stack.ts}`} x={i + 0.1} y={96} width={0.8} height={4} fill="#3b3341" fillOpacity={0.7} />,
            )}
            {stacks.map((stack, i) => (
              <rect key={stack.ts} x={i} y={0} width={1} height={100} fill="transparent">
                <title>{tooltip(stack)}</title>
              </rect>
            ))}
          </svg>
          {empty && <p className="absolute inset-0 grid place-items-center px-4 text-center text-muted">{empty}</p>}
        </div>
        <div className="flex justify-between text-[11px] text-muted">
          {ticks.map((ts, i) => (
            // Every other label only on narrow screens, so they never overlap.
            <span key={i} className={i % 2 === 1 ? 'hidden sm:inline' : undefined}>
              {label(ts)}
            </span>
          ))}
        </div>
      </div>
    </div>
  )
}

/** The series of a chart, with their colour. */
export function Legend({ series }: { series: Series[] }) {
  return (
    <ul className="flex flex-wrap gap-x-5 gap-y-2 text-[11px] text-muted">
      {series.map((s) => (
        <li key={s.key} className="flex min-w-0 items-center gap-2">
          <span className="size-[8px] shrink-0 rounded-[2px]" style={{ background: s.color }} />
          <span className="truncate">{s.name}</span>
        </li>
      ))}
    </ul>
  )
}

/** Buttons choosing one of `options`, like the period of a chart. */
export function Choice<T extends string>({ label, options, value, onChange, text }: { label: string; options: T[]; value: T; onChange: (value: T) => void; text: (option: T) => string }) {
  return (
    <div role="group" aria-label={label} className="flex rounded-md border border-line p-[3px]">
      {options.map((option) => (
        <button
          key={option}
          type="button"
          aria-pressed={value === option}
          onClick={() => onChange(option)}
          className={`rounded px-2 py-[3px] text-[11px] ${value === option ? 'bg-line font-medium text-fg' : 'text-muted hover:text-fg'}`}
        >
          {text(option)}
        </button>
      ))}
    </div>
  )
}
