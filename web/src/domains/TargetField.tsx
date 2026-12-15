import { useId } from 'react'
import { useTranslation } from 'react-i18next'
import { DocsLink } from '../components/DocsLink'
import { hasQuery, isRedirectDestination, isServiceName, type ProjectService, type PublishedPort, type TargetDraft } from '../lib/domains'
import { CHIP, FIELD } from '../lib/styles'
import { PortField } from './PortField'

/** The labels of the kinds of target. */
const MODES = {
  port: 'domainTarget.port',
  container: 'common.container',
  redirect: 'domainTarget.redirect',
} as const satisfies Record<TargetDraft['mode'], string>

/** Where a domain leads: a port of the server, typed or picked among those the project publishes, a service of the project and a port of its container, or another address it redirects to. */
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
        <Choice labelledBy={labelId} options={(Object.keys(MODES) as TargetDraft['mode'][]).map((mode) => ({ value: mode, label: t(MODES[mode]) }))} value={value.mode} onChange={(mode) => set({ mode })} />
      </div>
      {value.mode === 'port' ? (
        <PortField value={value.port} onChange={(port) => set({ port })} suggestions={ports} label={t('common.port')} />
      ) : value.mode === 'redirect' ? (
        <RedirectFields value={value} set={set} />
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
          <p className="text-[11px] text-muted">
            {t('domainTarget.containerHint')} <DocsLink section="domainContainers" />
          </p>
        </>
      )}
      {note && <p className="text-[11px] text-muted">{note}</p>}
    </div>
  )
}

/** One of a few options, side by side. */
function Choice<T extends string | boolean>({ labelledBy, options, value, onChange }: { labelledBy: string; options: { value: T; label: string }[]; value: T; onChange: (value: T) => void }) {
  return (
    <div role="group" aria-labelledby={labelledBy} className="flex rounded-md border border-line p-[3px]">
      {options.map((option) => (
        <button
          key={String(option.value)}
          type="button"
          aria-pressed={value === option.value}
          onClick={() => onChange(option.value)}
          className={`rounded px-2 py-[3px] text-[11px] ${value === option.value ? 'bg-line font-medium text-fg' : 'text-muted hover:text-fg'}`}
        >
          {option.label}
        </button>
      ))}
    </div>
  )
}

/** Where a domain redirects: the destination, permanent or temporary, and whether the path and query asked for follow it. */
function RedirectFields({ value, set }: { value: TargetDraft; set: (change: Partial<TargetDraft>) => void }) {
  const { t } = useTranslation()
  const id = useId()
  const noteId = useId()
  const statusId = useId()
  const typed = value.redirectTo.trim()
  const error = typed === '' ? null : !isRedirectDestination(typed) ? 'errors.invalid_redirect' : value.keepPath && hasQuery(typed) ? 'errors.redirect_query' : null

  return (
    <div className="flex min-w-0 flex-col gap-3">
      <div className="flex min-w-0 flex-col gap-1">
        <label htmlFor={id} className="text-[12px] text-muted">
          {t('domainTarget.redirectTo')}
        </label>
        <input
          id={id}
          className={`${FIELD} w-[340px] max-w-full font-mono`}
          inputMode="url"
          autoComplete="off"
          autoCapitalize="none"
          spellCheck={false}
          maxLength={2048}
          placeholder={t('domainTarget.redirectPlaceholder')}
          value={value.redirectTo}
          aria-invalid={!!error}
          aria-describedby={noteId}
          onChange={(e) => set({ redirectTo: e.target.value })}
        />
        {error ? (
          <p id={noteId} className="max-w-[340px] text-[11.5px] text-panne">
            {t(error)}
          </p>
        ) : (
          <p id={noteId} className="text-[11px] text-muted">
            {t('domainTarget.redirectHint')} <DocsLink section="domainRedirects" />
          </p>
        )}
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <span id={statusId} className="text-[12px] text-muted">
          {t('domainTarget.status')}
        </span>
        <Choice
          labelledBy={statusId}
          options={[
            { value: true, label: t('domainTarget.permanent') },
            { value: false, label: t('domainTarget.temporary') },
          ]}
          value={value.permanent}
          onChange={(permanent) => set({ permanent })}
        />
      </div>
      <label className="flex items-center gap-2 text-[12px]">
        <input type="checkbox" className="accent-braise" checked={value.keepPath} onChange={(e) => set({ keepPath: e.target.checked })} />
        {t('domainTarget.keepPath')}
      </label>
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
          {t('errors.invalid_service')}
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
