import type { ReactNode } from 'react'

/** Delay between two blocks, as in the Framer mock-up. */
const STAGGER_MS = 80
/**
 * Delay of the first block. The mock-up waits 5 s for its boot screen;
 * add that here once the boot screen exists.
 */
const BASE_DELAY_MS = 50

/** Fades its content in while rising 16 px, the n-th block after the previous one. */
export function Rise({ index, className, children }: { index: number; className?: string; children: ReactNode }) {
  return (
    <div className={`animate-rise ${className ?? ''}`} style={{ animationDelay: `${BASE_DELAY_MS + index * STAGGER_MS}ms` }}>
      {children}
    </div>
  )
}
