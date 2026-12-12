import { type ReactNode } from 'react'
import { createPortal } from 'react-dom'
import type { DropdownCore } from '../lib/useDropdownCore'

/** The floating panel, rendered in a portal so no ancestor can clip it. */
export function DropdownPanel({ core, className = '', children }: { core: DropdownCore; className?: string; children: ReactNode }) {
  if (!core.open) return null
  return createPortal(
    <div {...core.panelProps} className={`animate-fade overflow-y-auto overscroll-contain rounded-lg border border-line bg-panel p-1 shadow-2xl shadow-black/50 outline-none ${className}`}>
      {children}
    </div>,
    document.body,
  )
}
