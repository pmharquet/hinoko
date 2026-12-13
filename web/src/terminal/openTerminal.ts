import { useSyncExternalStore } from 'react'

// The server whose terminal is open: one at a time, over the whole app, so that
// a server card, the palette or any page can open it.
let current: string | null = null
const listeners = new Set<() => void>()

function set(serverId: string | null) {
  current = serverId
  listeners.forEach((listener) => listener())
}

/** Opens the terminal panel on a server (an online one: see `ServerCard`). */
export const openTerminal = (serverId: string) => set(serverId)

/** Closes the terminal panel, which ends its shell. */
export const closeTerminal = () => set(null)

/** The server whose terminal panel is open, if any. */
export function useOpenTerminal() {
  return useSyncExternalStore(
    (listener) => {
      listeners.add(listener)
      return () => listeners.delete(listener)
    },
    () => current,
  )
}
