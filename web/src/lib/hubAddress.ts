/** Whether `host` (a `location.hostname`) is on a private network or is the machine itself, where a clear-text `ws://` is acceptable. The agent resolves every other name itself, which the page cannot: a name outside these private shapes counts as public here. */
export function isPrivateHost(host: string): boolean {
  const h = host.replace(/^\[|\]$/g, '').replace(/\.$/, '').toLowerCase()
  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(h)
  if (v4) {
    const [a, b] = [Number(v4[1]), Number(v4[2])]
    return a === 127 || a === 10 || (a === 172 && b >= 16 && b < 32) || (a === 192 && b === 168) || (a === 169 && b === 254) || (a === 100 && b >= 64 && b < 128)
  }
  if (h.includes(':')) return h === '::1' || /^f[cd]/.test(h) || /^fe[89ab]/.test(h)
  return !h.includes('.') || ['.internal', '.local', '.localhost', '.lan', '.home.arpa'].some((s) => h.endsWith(s))
}

/** The hub's agent endpoint as seen from this page, or null when it would be a clear-text link to a public host. */
export function pageHubUrl(): string | null {
  if (location.protocol === 'https:') return `wss://${location.host}/api/agent`
  return isPrivateHost(location.hostname) ? `ws://${location.host}/api/agent` : null
}
