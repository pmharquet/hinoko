import type { TerminalCommand } from './types'

/** WebSocket address of a new terminal on the server, or in one of its containers, `cols` × `rows` characters. */
export function terminalUrl(serverId: string, cols: number, rows: number, container?: string) {
  const scheme = location.protocol === 'https:' ? 'wss' : 'ws'
  const params = new URLSearchParams({ cols: String(cols), rows: String(rows) })
  if (container) params.set('container', container)
  return `${scheme}://${location.host}/api/servers/${serverId}/terminal?${params}`
}

/** A text message of the terminal's WebSocket; keystrokes go as binary messages. */
export const terminalCommand = (command: TerminalCommand) => JSON.stringify(command)

/** Largest binary message the hub accepts: a longer paste is sent in pieces. */
export const MAX_INPUT = 32 * 1024
