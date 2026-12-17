import { useSyncExternalStore } from 'react'
import type { WorkspaceSession } from '../api/types'

/** An AI workspace's session a terminal attaches to: it keeps running once the terminal closes. */
export interface WorkspaceTarget {
  id: string
  name: string
  session: WorkspaceSession
}

/** Where the open terminal's shell runs: on the server, in one of its containers, or in an AI workspace's session. */
export interface TerminalTarget {
  serverId: string
  /** A shell in this container (by name) rather than a root shell on the server. */
  container?: string
  workspace?: WorkspaceTarget
}

// The open terminal: one at a time, over the whole app, so that a server card,
// a container list, the palette or any page can open it.
let current: TerminalTarget | null = null
const listeners = new Set<() => void>()

function set(target: TerminalTarget | null) {
  current = target
  listeners.forEach((listener) => listener())
}

/** Opens the terminal panel on a server (an online one: see `ServerCard`), or in one of its running containers. */
export const openTerminal = (serverId: string, container?: string) => set({ serverId, container })

/** Opens the terminal panel on a running AI workspace's session. */
export const openWorkspaceTerminal = (serverId: string, workspace: WorkspaceTarget) => set({ serverId, workspace })

/** Closes the terminal panel, which ends its shell. */
export const closeTerminal = () => set(null)

/** The open terminal panel's target, if any. */
export function useOpenTerminal() {
  return useSyncExternalStore(
    (listener) => {
      listeners.add(listener)
      return () => listeners.delete(listener)
    },
    () => current,
  )
}
