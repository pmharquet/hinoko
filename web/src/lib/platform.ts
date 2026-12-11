/** True on macOS / iOS, where shortcuts use ⌘ instead of Ctrl. */
export const isApple = /Mac|iPhone|iPad/.test(navigator.platform || navigator.userAgent)

/** Label of the command palette shortcut for this platform. */
export const paletteShortcut = isApple ? '⌘ K' : 'Ctrl K'
