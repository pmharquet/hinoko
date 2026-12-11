/** Mini bar chart: older bars are dim, the most recent ones light up; `null` is a slot without data. */
export function BarHistory({ values, from, to, height = 28 }: { values: (number | null)[]; from: string; to: string; height?: number }) {
  const max = Math.max(...values.map((v) => v ?? 0), 1e-9)
  const recent = Math.max(1, Math.round(values.length * 0.2))
  return (
    <div className="flex items-end gap-[3px]" style={{ height }} aria-hidden="true">
      {values.map((v, i) =>
        v === null ? (
          <span key={i} className="h-[18%] flex-1 rounded-[1px] bg-[#3b3341]/70" />
        ) : (
          <span
            key={i}
            className="flex-1 rounded-[1px]"
            style={{
              height: `${Math.max(18, (v / max) * 100)}%`,
              background: i >= values.length - recent ? to : from,
            }}
          />
        ),
      )}
    </div>
  )
}
