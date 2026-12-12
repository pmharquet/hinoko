import { useId } from 'react'
import { useTranslation } from 'react-i18next'
import { parsePort, type PublishedPort } from '../lib/domains'
import { FIELD, SECONDARY } from '../lib/styles'

/** A server port, typed or picked among those the project's containers publish. */
export function PortField({
  value,
  onChange,
  suggestions,
  label,
  note,
}: {
  value: string
  onChange: (value: string) => void
  suggestions: PublishedPort[]
  label: string
  /** Shown under the field. */
  note?: string
}) {
  const { t } = useTranslation()
  const id = useId()
  const errorId = useId()
  const invalid = Number.isNaN(parsePort(value))

  return (
    <div className="flex min-w-0 flex-col gap-1">
      <label htmlFor={id} className="text-[12px] text-muted">
        {label}
      </label>
      <input
        id={id}
        className={`${FIELD} w-[130px] font-mono`}
        inputMode="numeric"
        autoComplete="off"
        maxLength={5}
        placeholder={t('domainPort.placeholder')}
        value={value}
        aria-invalid={invalid}
        aria-describedby={invalid ? errorId : undefined}
        onChange={(e) => onChange(e.target.value)}
      />
      {invalid && (
        <p id={errorId} className="text-[11.5px] text-panne">
          {t('domainPort.invalid')}
        </p>
      )}
      {suggestions.length > 0 && (
        <div className="flex flex-wrap items-center gap-[6px] text-[11px]">
          <span className="text-muted">{t('domainPort.suggested')}</span>
          {suggestions.map((s) => {
            const picked = value.trim() === String(s.port)
            const containers = s.containers.join(', ')
            return (
              <button
                key={s.port}
                type="button"
                className={`${SECONDARY} max-w-[220px] truncate px-2 py-[2px] font-mono text-[11px] ${picked ? 'border-braise text-braise' : ''}`}
                aria-pressed={picked}
                title={containers}
                onClick={() => onChange(String(s.port))}
              >
                {t('domainPort.suggestion', { port: s.port, containers })}
              </button>
            )
          })}
        </div>
      )}
      {note && <p className="text-[11px] text-muted">{note}</p>}
    </div>
  )
}
