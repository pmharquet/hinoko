import { useId } from 'react'
import { useTranslation } from 'react-i18next'
import { isServiceName, type ProjectService, type PublishedPort, type TargetDraft } from '../lib/domains'
import { CHIP, FIELD } from '../lib/styles'
import { PortField } from './PortField'

/** Where a domain leads: a port of the server, typed or picked among those the project publishes, or a service of the project and a port of its container. */
export function TargetField({
  value,
  onChange,
  ports,
  services,
  label,
  note,
}: {
  value: TargetDraft
  onChange: (value: TargetDraft) => void
  /** The ports of the server the project's containers publish. */
  ports: PublishedPort[]
  services: ProjectService[]
  label: string
  /** Shown under the field. */
  note?: string
}) {
  const { t } = useTranslation()
  const labelId = useId()
  const set = (change: Partial<TargetDraft>) => onChange({ ...value, ...change })
  const exposed = services.find((s) => s.service === value.service.trim())?.ports ?? []

  return (
    <div className="flex min-w-0 flex-col gap-2">
      <div className="flex flex-wrap items-center gap-2">
        <span id={labelId} className="text-[12px] text-muted">
          {label}
        </span>
        <div role="group" aria-labelledby={labelId} className="flex rounded-md border border-line p-[3px]">
          {(['port', 'container'] as const).map((mode) => (
            <button
              key={mode}
              type="button"
              aria-pressed={value.mode === mode}
              onClick={() => set({ mode })}
              className={`rounded px-2 py-[3px] text-[11px] ${value.mode === mode ? 'bg-line font-medium text-fg' : 'text-muted hover:text-fg'}`}
            >
              {t(mode === 'port' ? 'domainTarget.port' : 'domainTarget.container')}
            </button>
          ))}
        </div>
      </div>
      {value.mode === 'port' ? (
        <PortField value={value.port} onChange={(port) => set({ port })} suggestions={ports} label={t('domainPort.label')} />
      ) : (
        <>
          <div className="flex flex-wrap items-start gap-3">
            <ServiceField value={value.service} onChange={(service) => set({ service })} services={services} />
            <PortField
              value={value.containerPort}
              onChange={(containerPort) => set({ containerPort })}
              suggestions={exposed.map((port) => ({ port, containers: [] }))}
              suggested={t('domainTarget.exposed')}
              label={t('domainTarget.containerPort')}
            />
          </div>
          <p className="text-[11px] text-muted">{t('domainTarget.containerHint')}</p>
        </>
      )}
      {note && <p className="text-[11px] text-muted">{note}</p>}
    </div>
  )
}

/** A Compose service of the project, typed or picked among those its containers run. */
function ServiceField({ value, onChange, services }: { value: string; onChange: (value: string) => void; services: ProjectService[] }) {
  const { t } = useTranslation()
  const id = useId()
  const errorId = useId()
  const invalid = value.trim() !== '' && !isServiceName(value.trim())

  return (
    <div className="flex min-w-0 flex-col gap-1">
      <label htmlFor={id} className="text-[12px] text-muted">
        {t('domainTarget.service')}
      </label>
      <input
        id={id}
        className={`${FIELD} w-[180px] font-mono`}
        autoComplete="off"
        autoCapitalize="none"
        spellCheck={false}
        maxLength={128}
        placeholder={t('domainTarget.servicePlaceholder')}
        value={value}
        aria-invalid={invalid}
        aria-describedby={invalid ? errorId : undefined}
        onChange={(e) => onChange(e.target.value)}
      />
      {invalid && (
        <p id={errorId} className="max-w-[260px] text-[11.5px] text-panne">
          {t('domainTarget.invalidService')}
        </p>
      )}
      {services.length > 0 && (
        <div className="flex max-w-[320px] flex-wrap items-center gap-[6px] text-[11px]">
          <span className="text-muted">{t('domainTarget.services')}</span>
          {services.map((s) => (
            <button key={s.service} type="button" className={`${CHIP} max-w-[160px] truncate font-mono`} aria-pressed={value.trim() === s.service} onClick={() => onChange(s.service)}>
              {s.service}
            </button>
          ))}
        </div>
      )}
    </div>
  )
}
