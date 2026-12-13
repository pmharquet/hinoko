/** The numeric parts of a version (`0.3.1`, `v0.3.1-dev+abc`), read like the hub does; `null` when unreadable. */
function parts(version: string): number[] | null {
  const core = version.trim().replace(/^v+/, '').split(/[-+]/)[0]
  const numbers = core.split('.')
  return numbers.every((n) => /^\d+$/.test(n)) ? numbers.map(Number) : null
}

/** Whether `version` is a readable version older than `than`; an unreadable one is not. */
export function isOlder(version: string, than: string): boolean {
  const a = parts(version)
  const b = parts(than)
  if (!a || !b) return false
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    const diff = (a[i] ?? 0) - (b[i] ?? 0)
    if (diff !== 0) return diff < 0
  }
  return false
}
