import type { TerminalCommand } from './types'

/** WebSocket address of a new terminal on the server, `cols` × `rows` characters. */
export function terminalUrl(serverId: string, cols: number, rows: number) {
  const scheme = location.protocol === 'https:' ? 'wss' : 'ws'
  return `${scheme}://${location.host}/api/servers/${serverId}/terminal?cols=${cols}&rows=${rows}`
}

/** A text message of the terminal's WebSocket; keystrokes go as binary messages. */
export const terminalCommand = (command: TerminalCommand) => JSON.stringify(command)

/** Largest binary message the hub accepts: a longer paste is sent in pieces. */
export const MAX_INPUT = 32 * 1024
