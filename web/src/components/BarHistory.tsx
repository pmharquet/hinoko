/** Mini bar chart: older bars are dim, the most recent ones light up. */
export function BarHistory({ values, from, to, height = 28 }: { values: number[]; from: string; to: string; height?: number }) {
  const max = Math.max(...values, 1)
  const recent = Math.max(1, Math.round(values.length * 0.2))
  return (
    <div className="flex items-end gap-[3px]" style={{ height }} aria-hidden="true">
      {values.map((v, i) => {
        const isRecent = i >= values.length - recent
        return (
          <span
            key={i}
            className="flex-1 rounded-[1px]"
            style={{
              height: `${Math.max(12, (v / max) * 100)}%`,
              background: isRecent ? to : from,
              opacity: isRecent ? 1 : 0.85,
            }}
          />
        )
      })}
    </div>
  )
}
