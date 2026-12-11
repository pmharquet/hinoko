import type { ReactNode } from 'react'
import { TONE_HEX, type Tone } from '../lib/tones'
import { PixelFlame } from './PixelFlame'

export type { Tone }

const TONES: Record<Tone, string> = {
  ok: 'bg-ok/12 text-ok',
  veille: 'bg-veille/12 text-veille',
  encours: 'bg-encours/12 text-encours',
  surveiller: 'bg-surveiller/12 text-surveiller',
  attention: 'bg-attention/12 text-attention',
  panne: 'bg-panne/12 text-panne',
  braise: 'bg-braise/12 text-braise',
}

/** Rounded status badge; `bare` drops the background (used inside cards). */
export function StatusPill({ tone, flame, bare, children }: { tone: Tone; flame?: boolean; bare?: boolean; children: ReactNode }) {
  return (
    <span className={`inline-flex shrink-0 items-center gap-[6px] whitespace-nowrap rounded-md text-[11px] font-medium ${bare ? TONES[tone].split(' ')[1] : `px-2 py-[3px] ${TONES[tone]}`}`}>
      {flame ? <PixelFlame color={TONE_HEX[tone]} /> : <span className="size-[6px] rounded-full bg-current" />}
      {children}
    </span>
  )
}
