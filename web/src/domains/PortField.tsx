import { useId } from 'react'
import { useTranslation } from 'react-i18next'
import { parsePort, type PublishedPort } from '../lib/domains'
import { CHIP, FIELD } from '../lib/styles'

/** A port, typed or picked among suggestions: by default those the project's containers publish on the server. */
export function PortField({
  value,
  onChange,
  suggestions,
  suggested,
  label,
  note,
}: {
  value: string
  onChange: (value: string) => void
  /** Without containers, a chip shows the port alone. */
  suggestions: PublishedPort[]
  /** Introduces the suggestions. */
  suggested?: string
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
          {t('errors.invalid_port')}
        </p>
      )}
      {suggestions.length > 0 && (
        <div className="flex flex-wrap items-center gap-[6px] text-[11px]">
          <span className="text-muted">{suggested ?? t('domainPort.suggested')}</span>
          {suggestions.map((s) => {
            const picked = value.trim() === String(s.port)
            const containers = s.containers.join(', ')
            return (
              <button
                key={s.port}
                type="button"
                className={`${CHIP} max-w-[220px] truncate font-mono`}
                aria-pressed={picked}
                title={containers || undefined}
                onClick={() => onChange(String(s.port))}
              >
                {containers ? t('domainPort.suggestion', { port: s.port, containers }) : s.port}
              </button>
            )
          })}
        </div>
      )}
      {note && <p className="text-[11px] text-muted">{note}</p>}
    </div>
  )
}
