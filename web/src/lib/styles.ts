/** Classes shared by forms. */
export const FIELD = 'rounded-md border border-line bg-bg px-3 py-2 text-fg outline-none transition-colors focus:border-braise'
export const BUTTON =
  'self-start rounded-md bg-braise px-3 py-2 font-medium text-bg transition-opacity disabled:cursor-default disabled:opacity-50'
/**
 * What every bordered secondary button shares, without padding or size: build
 * a button from one of the variants below, or add one here. An override
 * appended to a variant (`${SECONDARY} p-0`) loses when the variant already
 * sets that property: Tailwind orders utilities in its stylesheet, not by
 * their order in `className`.
 */
export const BUTTON_BASE = 'shrink-0 rounded-md border border-line transition-colors hover:bg-[#23252c] disabled:cursor-default disabled:opacity-50'
export const SECONDARY = `${BUTTON_BASE} px-3 py-[6px] text-[12px]`
/** A square button holding an icon only. */
export const ICON_BUTTON = `${BUTTON_BASE} grid size-7 place-items-center`
/** A small button that reads like a tag (a port, a suggestion); `aria-pressed` highlights it. */
export const CHIP = `${BUTTON_BASE} px-2 py-[3px] text-[11px] aria-pressed:border-braise aria-pressed:text-braise`
/** A shell command or a config file, shown as is. */
export const CODE = 'block overflow-x-auto rounded-md border border-line bg-bg px-3 py-2 font-mono text-[11.5px] whitespace-pre text-fg'
/** The confirmation of a dialog, sized like `SECONDARY` beside it. */
export const CONFIRM = 'rounded-md bg-braise px-3 py-[6px] text-[12px] font-medium text-bg transition-opacity disabled:cursor-default disabled:opacity-50'
/** A destructive confirmation. */
export const DANGER = 'rounded-md bg-panne px-3 py-[6px] text-[12px] font-medium text-bg disabled:cursor-default disabled:opacity-50'
