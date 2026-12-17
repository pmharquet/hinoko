import { lazy, Suspense, useEffect } from 'react'
import type { ServerSummary } from '../api/types'
import { closeTerminal, useOpenTerminal } from './openTerminal'

// xterm.js only loads once a terminal is opened, out of the main bundle.
const TerminalPanel = lazy(() => import('./TerminalPanel'))

/** The terminal panel, when one is open (see `openTerminal`). */
export function TerminalHost({ servers }: { servers: ServerSummary[] | undefined }) {
  const target = useOpenTerminal()
  // Signed out: the terminal does not come back with the next sign-in.
  useEffect(() => closeTerminal, [])
  const server = servers?.find((s) => s.id === target?.serverId)
  if (!server) return null
  const container = target?.container
  const workspace = target?.workspace
  return (
    <Suspense fallback={null}>
      <TerminalPanel
        key={`${server.id}/${container ?? ''}/${workspace ? `${workspace.id}/${workspace.session}` : ''}`}
        server={server}
        container={container}
        workspace={workspace}
        onClose={closeTerminal}
      />
    </Suspense>
  )
}
