import '@xterm/xterm/css/xterm.css'
import { FitAddon } from '@xterm/addon-fit'
import { type ITheme, Terminal } from '@xterm/xterm'
import { RotateCcw, SquareTerminal, X } from 'lucide-react'
import { useEffect, useId, useRef, useState } from 'react'
import { createPortal } from 'react-dom'
import { useTranslation } from 'react-i18next'
import { MAX_INPUT, terminalCommand, terminalUrl } from '../api/terminal'
import type { ServerSummary, TerminalEnd, TerminalEvent } from '../api/types'
import type { WorkspaceTarget } from './openTerminal'
import { isApple } from '../lib/platform'
import { SECONDARY } from '../lib/styles'
import { TONE_HEX } from '../lib/tones'
import { useScrollLock } from '../lib/useScrollLock'

const FONT = "'JetBrains Mono Variable', ui-monospace, monospace"
const FONT_SIZE = 13

/** The design tokens of index.css (bg, fg, line, muted) and the status tones, with lighter "bright" tints. */
const THEME: ITheme = {
  background: '#0d0b0f',
  foreground: '#f3eae0',
  cursor: TONE_HEX.braise,
  cursorAccent: '#0d0b0f',
  selectionBackground: 'rgba(255, 106, 31, 0.32)',
  black: '#2a2430',
  red: TONE_HEX.panne,
  green: TONE_HEX.ok,
  yellow: TONE_HEX.surveiller,
  blue: TONE_HEX.veille,
  magenta: TONE_HEX.encours,
  cyan: '#6fd6d0',
  white: '#d9cfc6',
  brightBlack: '#9a8fa3',
  brightRed: '#ff817a',
  brightGreen: '#8ae6a8',
  brightYellow: '#ffdd88',
  brightBlue: '#a5c9ff',
  brightMagenta: '#c7a8ff',
  brightCyan: '#9be6e1',
  brightWhite: '#f3eae0',
}

const COPY = isApple ? '⌘C' : 'Ctrl+C'
const PASTE = isApple ? '⌘V' : 'Ctrl+V'

/** How the session ended: the hub's reason, or the connection dropping. */
type End = { reason: TerminalEnd | 'disconnected'; exitCode: number | null; detail: string | null }

/** Message of each end, under `terminal.ended`. */
const END_MESSAGES = {
  exited: 'exited',
  server_offline: 'serverOffline',
  too_many: 'tooMany',
  failed: 'failed',
  signed_out: 'signedOut',
  agent_outdated: 'agentOutdated',
  disabled: 'disabled',
  disconnected: 'disconnected',
} as const satisfies Record<End['reason'], string>
type Phase = { kind: 'connecting' } | { kind: 'open' } | { kind: 'ended'; end: End }

/**
 * Copy and paste go through the browser, so the shell does not get them: with a
 * selection Ctrl+C copies (else it interrupts), Ctrl+Shift+C always copies,
 * Ctrl+V and Ctrl+Shift+V paste; ⌘C and ⌘V on Apple devices.
 */
function clipboardKeys(term: Terminal) {
  return (e: KeyboardEvent) => {
    if (e.type !== 'keydown') return true
    const key = e.key.toLowerCase()
    if (isApple) return !(e.metaKey && (key === 'c' || key === 'v'))
    if (!e.ctrlKey || e.altKey || e.metaKey) return true
    if (key === 'c' && (e.shiftKey || term.hasSelection())) {
      // Once copied, Ctrl+C interrupts again.
      setTimeout(() => term.clearSelection())
      return false
    }
    return key !== 'v'
  }
}

/**
 * A root shell on the server, or a shell in one of its containers, in a large panel; closing it ends the shell.
 * On an AI workspace's session, closing it only detaches: the session keeps running.
 */
export default function TerminalPanel({
  server,
  container,
  workspace,
  onClose,
}: {
  server: ServerSummary
  container?: string
  workspace?: WorkspaceTarget
  onClose: () => void
}) {
  useScrollLock(true)
  const { t } = useTranslation()
  const titleId = useId()
  const screenRef = useRef<HTMLDivElement>(null)
  const [term, setTerm] = useState<Terminal | null>(null)
  const [phase, setPhase] = useState<Phase>({ kind: 'connecting' })
  // A new session each time it changes.
  const [attempt, setAttempt] = useState(0)

  // The terminal, once its font is there (xterm measures it when opening).
  useEffect(() => {
    // What had focus before: given back on close.
    const opener = document.activeElement instanceof HTMLElement ? document.activeElement : null
    let dispose: (() => void) | undefined
    let cancelled = false
    void document.fonts
      .load(`${FONT_SIZE}px ${FONT}`)
      .catch(() => undefined)
      .then(() => {
        const screen = screenRef.current
        if (cancelled || !screen) return
        const terminal = new Terminal({ fontFamily: FONT, fontSize: FONT_SIZE, lineHeight: 1.15, cursorBlink: true, scrollback: 5_000, theme: THEME })
        const fit = new FitAddon()
        terminal.loadAddon(fit)
        terminal.attachCustomKeyEventHandler(clipboardKeys(terminal))
        terminal.open(screen)
        fit.fit()
        terminal.focus()
        let frame = 0
        const observer = new ResizeObserver(() => {
          cancelAnimationFrame(frame)
          frame = requestAnimationFrame(() => fit.fit())
        })
        observer.observe(screen)
        setTerm(terminal)
        dispose = () => {
          cancelAnimationFrame(frame)
          observer.disconnect()
          terminal.dispose()
        }
      })
    return () => {
      cancelled = true
      dispose?.()
      setTerm(null)
      if (opener?.isConnected) opener.focus()
    }
  }, [])

  // One session on the server per attempt.
  useEffect(() => {
    if (!term) return
    let socket: WebSocket | undefined
    let ended = false
    const end = (next: End) => {
      ended = true
      // No cursor once nothing reads the keys (a reconnection resets the terminal).
      term.write('\x1b[?25l')
      setPhase({ kind: 'ended', end: next })
    }
    const encoder = new TextEncoder()
    const send = (bytes: Uint8Array<ArrayBuffer>) => {
      if (socket?.readyState !== WebSocket.OPEN) return
      for (let at = 0; at < bytes.length; at += MAX_INPUT) socket.send(bytes.subarray(at, at + MAX_INPUT))
    }
    const subscriptions = [
      term.onData((data) => send(encoder.encode(data))),
      // Some mouse reports: one byte per character.
      term.onBinary((data) => send(Uint8Array.from(data, (c) => c.charCodeAt(0) & 0xff))),
      term.onResize(({ cols, rows }) => {
        if (socket?.readyState === WebSocket.OPEN) socket.send(terminalCommand({ type: 'resize', cols, rows }))
      }),
    ]
    // Not right away: React's development double mount would open a shell for nothing.
    const timer = setTimeout(() => {
      const ws = new WebSocket(terminalUrl(server.id, term.cols, term.rows, container, workspace))
      socket = ws
      ws.binaryType = 'arraybuffer'
      ws.onopen = () => setPhase({ kind: 'open' })
      ws.onmessage = (message) => {
        if (typeof message.data === 'string') {
          const event = JSON.parse(message.data) as TerminalEvent
          if (event.type === 'ended') end({ reason: event.reason, exitCode: event.exit_code, detail: event.detail })
          return
        }
        // Acknowledged once on screen: the shell waits while the screen lags behind.
        term.write(new Uint8Array(message.data as ArrayBuffer), () => {
          if (ws.readyState === WebSocket.OPEN) ws.send(terminalCommand({ type: 'ack' }))
        })
      }
      ws.onclose = () => {
        if (!ended) end({ reason: 'disconnected', exitCode: null, detail: null })
      }
    })
    return () => {
      clearTimeout(timer)
      subscriptions.forEach((s) => s.dispose())
      if (socket) {
        socket.onclose = null
        socket.close()
      }
    }
  }, [term, server.id, container, workspace, attempt])

  const reconnect = () => {
    term?.reset()
    term?.focus()
    setPhase({ kind: 'connecting' })
    setAttempt((n) => n + 1)
  }

  const ended = phase.kind === 'ended' ? phase.end : null
  const endMessage =
    ended &&
    (ended.reason === 'exited' && ended.exitCode !== null && ended.exitCode !== 0
      ? t('terminal.ended.exitedWithCode', { code: ended.exitCode })
      : t(`terminal.ended.${END_MESSAGES[ended.reason]}`))

  return createPortal(
    <div className="fixed inset-0 z-50 flex justify-center p-3 sm:p-6">
      <div aria-hidden="true" className="absolute inset-0 animate-fade bg-[#08060a]/70" />
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        className="relative flex h-full max-h-[900px] w-full max-w-[1280px] animate-pop flex-col self-center overflow-hidden rounded-xl border border-[#3a3340] bg-panel shadow-2xl shadow-black/50"
      >
        <div className="flex items-center gap-3 border-b border-line px-4 py-[11px]">
          <SquareTerminal className="size-4 shrink-0 text-muted" strokeWidth={1.5} />
          <h2 id={titleId} className="min-w-0 flex-1 truncate text-[13px] font-medium">
            {workspace
              ? t('terminal.workspaceTitle', {
                  session: workspace.session === 'agent' ? t('aiWorkspaces.title') : t('aiWorkspaces.shell'),
                  workspace: workspace.name,
                  name: server.name,
                })
              : container
                ? t('terminal.containerTitle', { container, name: server.name })
                : t('terminal.title', { name: server.name })}
          </h2>
          {phase.kind === 'connecting' && <span className="shrink-0 text-[11.5px] text-muted">{t('terminal.connecting')}</span>}
          <button
            type="button"
            aria-label={workspace ? t('common.close') : t('terminal.close')}
            title={workspace ? t('common.close') : t('terminal.close')}
            onClick={onClose}
            className="-mr-1 grid size-7 shrink-0 place-items-center rounded-md text-muted hover:text-fg"
          >
            <X className="size-4" />
          </button>
        </div>

        <div className="relative min-h-0 flex-1 bg-bg py-2 pl-3 pr-1">
          <div ref={screenRef} className="h-full w-full" />
          {ended && (
            <div role="status" className="absolute inset-x-3 bottom-3 flex flex-wrap items-center gap-x-4 gap-y-2 rounded-lg border border-line bg-panel/95 px-4 py-3 shadow-xl shadow-black/40 sm:inset-x-auto sm:left-1/2 sm:max-w-[560px] sm:-translate-x-1/2">
              <div className="min-w-0 flex-1">
                <p>{endMessage}</p>
                {ended.detail && <p className="mt-[2px] break-words font-mono text-[11px] text-muted">{ended.detail}</p>}
              </div>
              {ended.reason !== 'signed_out' && (
                <button type="button" onClick={reconnect} className={`${SECONDARY} flex items-center gap-2`}>
                  <RotateCcw className="size-[13px]" strokeWidth={1.75} />
                  {t('terminal.reconnect')}
                </button>
              )}
            </div>
          )}
        </div>

        <div className="flex items-center gap-4 border-t border-line bg-[#110f14] px-4 py-2 text-[11px] text-muted">
          <span className="min-w-0 flex-1 truncate">{workspace ? t('terminal.inWorkspace') : container ? t('terminal.inContainer') : t('terminal.root')}</span>
          <span className="shrink-0 max-sm:hidden">{t('terminal.shortcuts', { copy: COPY, paste: PASTE })}</span>
        </div>
      </div>
    </div>,
    document.body,
  )
}
