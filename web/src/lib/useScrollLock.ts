import { useEffect } from 'react'

/** Stops the page from scrolling while `active` (drawers, dialogs). */
export function useScrollLock(active: boolean) {
  useEffect(() => {
    if (!active) return
    const root = document.documentElement
    const previous = { overflow: root.style.overflow, gutter: root.style.scrollbarGutter }
    root.style.overflow = 'hidden'
    // Keep the scrollbar's room so the layout does not jump.
    root.style.scrollbarGutter = 'stable'
    return () => {
      root.style.overflow = previous.overflow
      root.style.scrollbarGutter = previous.gutter
    }
  }, [active])
}
