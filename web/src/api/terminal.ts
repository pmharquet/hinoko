import { useAuth } from './auth'
import { useServers } from './hub'
import type { TerminalCommand, WorkspaceSession } from './types'

/**
 * WebSocket address of a new terminal on the server, in one of its containers,
 * or attached to an AI workspace's session, `cols` × `rows` characters.
 */
export function terminalUrl(serverId: string, cols: number, rows: number, container?: string, workspace?: { id: string; session: WorkspaceSession }) {
  const scheme = location.protocol === 'https:' ? 'wss' : 'ws'
  const params = new URLSearchParams({ cols: String(cols), rows: String(rows) })
  if (container) params.set('container', container)
  if (workspace) params.set('session', workspace.session)
  const path = workspace ? `workspaces/${workspace.id}` : `servers/${serverId}`
  return `${scheme}://${location.host}/api/${path}/terminal?${params}`
}

/** A text message of the terminal's WebSocket; keystrokes go as binary messages. */
export const terminalCommand = (command: TerminalCommand) => JSON.stringify(command)

/** Largest binary message the hub accepts: a longer paste is sent in pieces. */
export const MAX_INPUT = 32 * 1024

/** Whether the hub offers terminals (`HINOKO_TERMINAL`): when not, the UI shows none. */
export function useTerminalEnabled() {
  const { data } = useAuth()
  return data?.kind === 'user' && data.terminal
}

/** Whether a terminal can be offered on a server: the hub offers them and the server's agent does not refuse them. */
export function useServerTerminal(serverId: string) {
  const enabled = useTerminalEnabled()
  const { data: servers } = useServers()
  return enabled && (servers?.find((s) => s.id === serverId)?.terminal ?? true)
}
