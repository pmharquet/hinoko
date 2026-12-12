import { Check, ChevronDown } from 'lucide-react'
import { type ReactNode, useId } from 'react'
import { ITEM_CLASS, TRIGGER_FOCUS, useDropdownCore } from '../lib/useDropdownCore'
import { DropdownPanel } from './DropdownCore'

export interface DropdownOption<V extends string = string> {
  value: V
  /** Plain text: shown in the trigger and used by type-ahead. */
  label: string
  /** Leading element (icon, status flame…). */
  icon?: ReactNode
  /** Trailing element (status pill, count, hint…). */
  hint?: ReactNode
  disabled?: boolean
}

/** Custom select: a button showing the current value that opens a listbox. */
export function Dropdown<V extends string = string>({
  value,
  onChange,
  options,
  label,
  className = '',
  panelClassName = '',
  iconInTrigger = true,
  icon,
  placeholder,
}: {
  value: V
  onChange: (value: V) => void
  options: DropdownOption<V>[]
  /** Accessible name (not displayed). */
  label: string
  /** Extra classes for the trigger button. */
  className?: string
  panelClassName?: string
  /** Repeat the selected option's icon in the trigger (off when the status is shown next to it). */
  iconInTrigger?: boolean
  /** Fixed leading element of the trigger, whatever the value. */
  icon?: ReactNode
  /** Shown, dimmed, while no option is selected. */
  placeholder?: string
}) {
  const labelId = useId()
  const valueId = useId()
  const selectedIndex = options.findIndex((o) => o.value === value)
  const selected = options[selectedIndex]

  const core = useDropdownCore({
    role: 'listbox',
    label,
    count: options.length,
    initialIndex: selectedIndex,
    isDisabled: (i) => !!options[i]?.disabled,
    getTextValue: (i) => options[i]?.label ?? '',
    onActivate: (i) => onChange(options[i].value),
  })

  return (
    <>
      <button {...core.triggerProps} aria-labelledby={`${labelId} ${valueId}`} className={`inline-flex min-w-0 items-center gap-2 rounded-md ${TRIGGER_FOCUS} ${className}`}>
        <span id={labelId} className="sr-only">
          {label}
        </span>
        {icon}
        {iconInTrigger && selected?.icon}
        <span id={valueId} className={`truncate ${selected ? '' : 'text-muted'}`}>
          {selected?.label ?? placeholder}
        </span>
        <ChevronDown aria-hidden="true" className={`size-3 shrink-0 text-muted transition-transform ${core.open ? 'rotate-180' : ''}`} />
      </button>
      <DropdownPanel core={core} className={panelClassName}>
        {options.map((o, i) => (
          <div key={o.value} {...core.getItemProps(i)} aria-selected={o.value === value} className={ITEM_CLASS}>
            {o.icon}
            <span className="min-w-0 flex-1 truncate">{o.label}</span>
            {o.hint}
            <Check aria-hidden="true" className={`size-[13px] shrink-0 text-muted ${o.value === value ? '' : 'invisible'}`} />
          </div>
        ))}
      </DropdownPanel>
    </>
  )
}

export interface MenuItem {
  id: string
  /** Plain text: also used by type-ahead. */
  label: string
  icon?: ReactNode
  hint?: ReactNode
  disabled?: boolean
  onSelect: () => void
}

/** Action menu: a trigger button that opens a `role="menu"` of `menuitem`s. */
export function Menu({
  items,
  label,
  children,
  className = '',
  panelClassName = '',
}: {
  items: MenuItem[]
  /** Accessible name of the trigger and the menu. */
  label: string
  /** Trigger content. */
  children: ReactNode
  className?: string
  panelClassName?: string
}) {
  const core = useDropdownCore({
    role: 'menu',
    label,
    count: items.length,
    isDisabled: (i) => !!items[i]?.disabled,
    getTextValue: (i) => items[i]?.label ?? '',
    onActivate: (i) => items[i].onSelect(),
  })

  return (
    <>
      <button {...core.triggerProps} aria-label={label} className={`inline-flex items-center justify-center gap-2 rounded-md ${TRIGGER_FOCUS} ${className}`}>
        {children}
      </button>
      <DropdownPanel core={core} className={panelClassName}>
        {items.map((item, i) => (
          <div key={item.id} {...core.getItemProps(i)} className={ITEM_CLASS}>
            {item.icon}
            <span className="min-w-0 flex-1 truncate">{item.label}</span>
            {item.hint}
          </div>
        ))}
      </DropdownPanel>
    </>
  )
}
