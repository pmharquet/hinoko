import { useEffect, useRef, useState } from 'react'
import type { ServerSummary } from '../api/types'
import { TONE_HEX } from '../lib/tones'
import { PixelFlame } from './PixelFlame'

const SEEN_KEY = 'hinoko:boot-seen'
/** From the mock-up's "Écran d’allumage": waiting state, then lit state, then auto close. */
const MIN_WAIT_MS = 1200
const CLOSE_AFTER_MS = 2600
const FADE_MS = 400

function shouldShow() {
  if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) return false
  try {
    return sessionStorage.getItem(SEEN_KEY) === null
  } catch {
    return true
  }
}

/**
 * "Allumage" splash: shown once per browser session, never with reduced motion.
 * It only turns lit once the hub reports a server online.
 */
export function BootSplash({ servers, failed }: { servers: ServerSummary[] | undefined; failed: boolean }) {
  // Decided at first render so the overlay is there from the first paint.
  const [visible, setVisible] = useState(shouldShow)
  const [waited, setWaited] = useState(false)
  const [leaving, setLeaving] = useState(false)
  const dialogRef = useRef<HTMLDivElement>(null)

  const online = servers?.filter((s) => s.online).length ?? 0
  const resolved = waited && (servers !== undefined || failed)
  const lit = resolved && online > 0

  useEffect(() => {
    if (!visible) return
    try {
      sessionStorage.setItem(SEEN_KEY, '1')
    } catch {
      // Private mode: the splash may come back on reload, which is harmless.
    }
    dialogRef.current?.focus()
    const t = setTimeout(() => setWaited(true), MIN_WAIT_MS)
    return () => clearTimeout(t)
  }, [visible])

  useEffect(() => {
    if (!visible || !resolved) return
    const t = setTimeout(() => setLeaving(true), CLOSE_AFTER_MS)
    return () => clearTimeout(t)
  }, [visible, resolved])

  useEffect(() => {
    if (!leaving) return
    const t = setTimeout(() => setVisible(false), FADE_MS)
    return () => clearTimeout(t)
  }, [leaving])

  if (!visible) return null
  const dismiss = () => setLeaving(true)

  const title = lit ? 'Ton foyer est allumé' : 'Allume ton foyer'
  const status = !resolved
    ? 'hinoko cherche ses agents…'
    : lit
      ? `${online} serveur${online > 1 ? 's' : ''} en ligne. hinoko veille sur ${online > 1 ? 'eux' : 'lui'}.`
      : failed
        ? 'Impossible de joindre le hub pour l’instant.'
        : 'Aucun agent connecté pour l’instant.'

  return (
    <div
      ref={dialogRef}
      role="dialog"
      aria-modal="true"
      aria-labelledby="boot-title"
      tabIndex={-1}
      onClick={dismiss}
      onKeyDown={(e) => {
        if (e.key === 'Tab') return
        e.preventDefault()
        dismiss()
      }}
      style={{ transitionDuration: `${FADE_MS}ms` }}
      className={`fixed inset-0 z-[60] flex items-center justify-center bg-bg/[0.94] px-4 outline-none transition-opacity ${leaving ? 'opacity-0' : 'animate-fade'}`}
    >
      <div
        onClick={(e) => e.stopPropagation()}
        className={`flex w-full max-w-[520px] animate-pop flex-col items-center gap-[18px] rounded-[14px] border bg-panel px-9 pt-9 pb-8 shadow-[0_1px_2px_rgba(0,0,0,.35),0_8px_24px_rgba(0,0,0,.35),0_24px_64px_rgba(0,0,0,.3)] transition-colors duration-500 ${lit ? 'border-[#1F4A30]' : 'border-line'}`}
      >
        <div className="relative flex h-[120px] w-[160px] items-center justify-center">
          <div
            aria-hidden="true"
            className={`absolute inset-0 transition-opacity duration-500 ${lit ? 'opacity-100' : 'opacity-0'}`}
            style={{ background: 'radial-gradient(closest-side, rgba(255,106,31,.35), transparent)' }}
          />
          <div className="relative">
            <PixelFlame color={TONE_HEX.braise} scale={lit ? 7 : 5} />
          </div>
        </div>

        <h2 id="boot-title" className="text-center font-brand text-[26px] font-bold tracking-[-0.3px]">
          {title}
        </h2>
        <p role="status" className="flex max-w-[40ch] items-center gap-2 text-balance text-center text-[13px] text-muted">
          {!resolved && <span aria-hidden="true" className="size-[6px] animate-pulse rounded-full bg-braise" />}
          {status}
        </p>

        {resolved && (
          <button
            type="button"
            autoFocus
            onClick={dismiss}
            className="cursor-pointer rounded-lg bg-braise px-[18px] py-[10px] text-[13px] font-semibold text-[#1a0d05]"
          >
            Voir mon foyer
          </button>
        )}
      </div>
    </div>
  )
}