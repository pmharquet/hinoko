import { type CSSProperties, type KeyboardEvent, useCallback, useEffect, useId, useLayoutEffect, useRef, useState } from 'react'

/** Gap between the trigger and the panel, and minimum distance to the viewport edge. */
const GAP = 4
const MARGIN = 8
const MAX_HEIGHT = 320
const TYPEAHEAD_RESET_MS = 600

const normalize = (s: string) => s.normalize('NFD').replace(/\p{Diacritic}/gu, '').toLowerCase()

export interface DropdownCoreOptions {
  /** `listbox` for a select (options), `menu` for an action menu (menuitems). */
  role: 'listbox' | 'menu'
  /** Accessible name of the panel. */
  label: string
  count: number
  /** Index highlighted when the panel opens (the current value for a select). */
  initialIndex?: number
  isDisabled?: (index: number) => boolean
  /** Text used by type-ahead; omit to turn type-ahead off. */
  getTextValue?: (index: number) => string
  /** Called when an item is chosen (click, Enter or Space); the panel then closes. */
  onActivate: (index: number) => void
}

/**
 * Shared behaviour of the dropdowns: open state, keyboard, outside click,
 * viewport-aware placement and ARIA wiring.
 *
 * Focus moves to the panel on open (`aria-activedescendant` tracks the
 * highlighted item) and goes back to the trigger on close.
 */
export function useDropdownCore({ role, label, count, initialIndex = -1, isDisabled, getTextValue, onActivate }: DropdownCoreOptions) {
  const baseId = useId()
  const panelId = `${baseId}-panel`
  const itemRole = role === 'listbox' ? 'option' : 'menuitem'
  const [open, setOpen] = useState(false)
  const [active, setActive] = useState(-1)
  const [place, setPlace] = useState<{ left: number; minWidth: number; maxHeight: number; top?: number; bottom?: number }>()
  const triggerRef = useRef<HTMLButtonElement>(null)
  const panelRef = useRef<HTMLDivElement>(null)
  const typed = useRef({ text: '', timer: 0 })

  const itemId = useCallback((i: number) => `${baseId}-item-${i}`, [baseId])
  const enabled = useCallback((i: number) => i >= 0 && i < count && !isDisabled?.(i), [count, isDisabled])

  /** Next enabled index from `from` in direction `step`, wrapping around. */
  const move = (from: number, step: 1 | -1) => {
    for (let n = 1; n <= count; n++) {
      const i = (((from + step * n) % count) + count) % count
      if (enabled(i)) return i
    }
    return -1
  }

  const openPanel = (at: 'initial' | 'first' | 'last' = 'initial') => {
    if (count === 0) return
    const start = at === 'first' ? move(-1, 1) : at === 'last' ? move(count, -1) : enabled(initialIndex) ? initialIndex : move(-1, 1)
    setActive(start)
    setPlace(undefined)
    setOpen(true)
  }

  const close = useCallback((restoreFocus = true) => {
    setOpen(false)
    if (restoreFocus) triggerRef.current?.focus()
  }, [])

  const activate = (i: number) => {
    if (!enabled(i)) return
    close()
    onActivate(i)
  }

  // Place the panel under the trigger, or above it when there is no room below;
  // aligned on the trigger's left edge, or on its right edge (opening leftwards)
  // when it would overflow the window on the right.
  const reposition = useCallback(() => {
    const trigger = triggerRef.current
    const panel = panelRef.current
    if (!trigger || !panel) return
    const r = trigger.getBoundingClientRect()
    const height = Math.min(panel.scrollHeight, MAX_HEIGHT)
    const below = window.innerHeight - r.bottom - GAP - MARGIN
    const above = r.top - GAP - MARGIN
    const flip = height > below && above > below
    const width = Math.max(panel.offsetWidth, r.width)
    const fitsRight = r.left + width <= window.innerWidth - MARGIN
    const left = Math.max(MARGIN, fitsRight ? r.left : Math.min(r.right, window.innerWidth - MARGIN) - width)
    setPlace({
      left,
      minWidth: r.width,
      maxHeight: Math.min(MAX_HEIGHT, flip ? above : below),
      ...(flip ? { bottom: window.innerHeight - r.top + GAP } : { top: r.bottom + GAP }),
    })
  }, [])

  useLayoutEffect(() => {
    if (open) reposition()
  }, [open, count, reposition])

  useEffect(() => {
    if (!open) return
    panelRef.current?.focus({ preventScroll: true })
    const onPointerDown = (e: PointerEvent) => {
      const target = e.target as Node
      if (!triggerRef.current?.contains(target) && !panelRef.current?.contains(target)) close(false)
    }
    document.addEventListener('pointerdown', onPointerDown)
    window.addEventListener('resize', reposition)
    window.addEventListener('scroll', reposition, true)
    return () => {
      document.removeEventListener('pointerdown', onPointerDown)
      window.removeEventListener('resize', reposition)
      window.removeEventListener('scroll', reposition, true)
    }
  }, [open, close, reposition])

  useEffect(() => {
    if (open && active >= 0) document.getElementById(itemId(active))?.scrollIntoView({ block: 'nearest' })
  }, [open, active, itemId])

  useEffect(() => () => window.clearTimeout(typed.current.timer), [])

  const onTriggerKeyDown = (e: KeyboardEvent) => {
    // Enter and Space already click the button, which toggles the panel.
    if (e.key === 'ArrowDown') {
      e.preventDefault()
      openPanel()
    } else if (e.key === 'ArrowUp') {
      e.preventDefault()
      openPanel(role === 'menu' ? 'last' : 'initial')
    }
  }

  const onPanelKeyDown = (e: KeyboardEvent) => {
    if (e.altKey || e.ctrlKey || e.metaKey) return
    switch (e.key) {
      case 'ArrowDown':
        e.preventDefault()
        return setActive(move(active, 1))
      case 'ArrowUp':
        e.preventDefault()
        return setActive(move(active === -1 ? 0 : active, -1))
      case 'Home':
        e.preventDefault()
        return setActive(move(-1, 1))
      case 'End':
        e.preventDefault()
        return setActive(move(count, -1))
      case 'Enter':
        e.preventDefault()
        return activate(active)
      case 'Escape':
        e.preventDefault()
        return close()
      case 'Tab':
        // Focus goes back to the trigger, then Tab carries on from there.
        return close()
    }
    if (e.key === ' ' && !typed.current.text) {
      e.preventDefault()
      return activate(active)
    }
    if (getTextValue && e.key.length === 1) {
      e.preventDefault()
      const t = typed.current
      window.clearTimeout(t.timer)
      t.text += normalize(e.key)
      t.timer = window.setTimeout(() => (t.text = ''), TYPEAHEAD_RESET_MS)
      // Same letter repeated cycles through the matches; otherwise match the whole prefix.
      const cycling = [...t.text].every((c) => c === t.text[0])
      const prefix = cycling ? t.text[0] : t.text
      for (let n = cycling ? 1 : 0; n <= count; n++) {
        const i = (active + n + count) % count
        if (enabled(i) && normalize(getTextValue(i)).startsWith(prefix)) return setActive(i)
      }
    }
  }

  const triggerProps = {
    ref: triggerRef,
    type: 'button' as const,
    'aria-haspopup': role,
    'aria-expanded': open,
    'aria-controls': open ? panelId : undefined,
    onClick: () => (open ? close() : openPanel()),
    onKeyDown: onTriggerKeyDown,
  }

  const panelProps = {
    ref: panelRef,
    id: panelId,
    role,
    tabIndex: -1,
    'aria-label': label,
    'aria-activedescendant': active >= 0 ? itemId(active) : undefined,
    onKeyDown: onPanelKeyDown,
    style: { position: 'fixed', zIndex: 60, visibility: place ? 'visible' : 'hidden', ...place } satisfies CSSProperties as CSSProperties,
  }

  const getItemProps = (i: number) => ({
    id: itemId(i),
    role: itemRole,
    'aria-disabled': isDisabled?.(i) || undefined,
    'data-active': i === active || undefined,
    onMouseMove: () => enabled(i) && i !== active && setActive(i),
    onClick: () => activate(i),
  })

  return { open, close, triggerProps, panelProps, getItemProps }
}

export type DropdownCore = ReturnType<typeof useDropdownCore>

/** Row styling shared by options and menu items; the highlight is driven by `data-active`. */
export const ITEM_CLASS =
  'flex cursor-pointer items-center gap-[10px] rounded-md px-[10px] py-2 text-[12.5px] data-[active]:bg-[#221d27] aria-disabled:cursor-default aria-disabled:text-fg/45'

/** Focus ring for triggers. */
export const TRIGGER_FOCUS = 'outline-none focus-visible:ring-2 focus-visible:ring-braise/60'
