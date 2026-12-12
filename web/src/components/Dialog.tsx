import { type ReactNode, useEffect, useId, useRef, useState } from 'react'
import { createPortal } from 'react-dom'
import { X } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { useScrollLock } from '../lib/useScrollLock'

const FIELDS = 'input:not([disabled]):not([type="hidden"]), textarea:not([disabled]), select:not([disabled])'
const FOCUSABLE = 'input:not([disabled]), button:not([disabled]), select, textarea, [href], [tabindex]:not([tabindex="-1"])'

/**
 * Modal dialog: closes on Escape and on the backdrop, keeps focus inside, gives it back on close.
 * Rendered in a portal, so no transformed or clipping ancestor (cards, page blocks) can trap it.
 */
export function Dialog({
  title,
  onClose,
  children,
  footer,
  className = '',
}: {
  title: string
  onClose: () => void
  children: ReactNode
  /** Actions, pinned under the scrolling content. */
  footer?: ReactNode
  className?: string
}) {
  useScrollLock(true)
  const { t } = useTranslation()
  const titleId = useId()
  const ref = useRef<HTMLDivElement>(null)
  // Read at render: autofocus moves focus before effects run.
  const [opener] = useState(() => (document.activeElement instanceof HTMLElement ? document.activeElement : null))

  useEffect(() => {
    const dialog = ref.current
    // Its first field, else its first control (a menu that opened it may have taken autofocus back).
    if (dialog && !dialog.contains(document.activeElement)) (dialog.querySelector<HTMLElement>(FIELDS) ?? dialog.querySelector<HTMLElement>(FOCUSABLE))?.focus()
    return () => {
      if (opener?.isConnected) opener.focus()
    }
  }, [opener])

  const onKeyDown = (e: React.KeyboardEvent) => {
    // An open menu inside handles its own Escape.
    if (e.key === 'Escape' && !e.defaultPrevented) {
      e.preventDefault()
      onClose()
    } else if (e.key === 'Tab') {
      const focusable = ref.current?.querySelectorAll<HTMLElement>(FOCUSABLE)
      if (!focusable?.length) return e.preventDefault()
      const first = focusable[0]
      const last = focusable[focusable.length - 1]
      if (e.shiftKey && document.activeElement === first) {
        e.preventDefault()
        last.focus()
      } else if (!e.shiftKey && document.activeElement === last) {
        e.preventDefault()
        first.focus()
      }
    }
  }

  return createPortal(
    <div className="fixed inset-0 z-50 flex justify-center px-4 pt-[10vh] max-sm:pt-6">
      <div aria-hidden="true" className="absolute inset-0 animate-fade bg-[#08060a]/60" onClick={onClose} />
      <div
        ref={ref}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        onKeyDown={onKeyDown}
        className={`relative flex max-h-[min(720px,calc(100dvh-10vh-24px))] w-full max-w-[560px] animate-pop flex-col self-start overflow-hidden rounded-xl border border-[#3a3340] bg-panel shadow-2xl shadow-black/50 ${className}`}
      >
        <div className="flex items-center gap-3 border-b border-line px-5 py-[14px]">
          <h2 id={titleId} className="min-w-0 flex-1 truncate text-[14px] font-medium">
            {title}
          </h2>
          <button type="button" aria-label={t('common.close')} onClick={onClose} className="-mr-1 grid size-7 place-items-center rounded-md text-muted hover:text-fg">
            <X className="size-4" />
          </button>
        </div>
        <div className="min-h-0 flex-1 overflow-y-auto overscroll-contain px-5 py-4">{children}</div>
        {footer && <div className="flex flex-wrap items-center justify-end gap-2 border-t border-line bg-[#110f14] px-5 py-3">{footer}</div>}
      </div>
    </div>,
    document.body,
  )
}
