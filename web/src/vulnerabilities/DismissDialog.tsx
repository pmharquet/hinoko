import { useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import type { DismissalReason, Vulnerability, VulnLocation } from '../api/types'
import { useDismissVulnerability } from '../api/vulnerabilities'
import { Dialog } from '../components/Dialog'
import { DocsLink } from '../components/DocsLink'
import { useApiError } from '../lib/apiError'
import { CONFIRM, FIELD, SECONDARY } from '../lib/styles'

const DISMISSAL_REASONS: DismissalReason[] = ['false_positive', 'not_affected', 'accepted_risk']

/** As the hub keeps it. */
const MAX_NOTE = 1000

type Scope = 'here' | 'everywhere'

/** Marks a vulnerability of a package as needing no action: a reason, here or on every server, and a note. */
export function DismissDialog({
  vulnerability: v,
  serverId,
  location,
  where,
  onClose,
}: {
  vulnerability: Vulnerability
  serverId: string
  location: VulnLocation
  /** The location and its server, as the page names them. */
  where: string
  onClose: () => void
}) {
  const { t } = useTranslation()
  const id = useId()
  const errorText = useApiError()
  const dismiss = useDismissVulnerability()
  const [reason, setReason] = useState<DismissalReason>('false_positive')
  const [scope, setScope] = useState<Scope>('here')
  const [note, setNote] = useState('')

  const submit = () =>
    dismiss.mutate(
      {
        vulnerability: v.id,
        package: v.package,
        place: scope === 'here' ? { server_id: serverId, location } : null,
        reason,
        note: note.trim() || null,
      },
      { onSuccess: onClose },
    )

  const radio = <T extends string>(name: string, value: T, checked: boolean, onChange: (value: T) => void, label: string, hint: string) => (
    <div key={value} className="flex flex-col gap-[2px]">
      <label htmlFor={`${id}-${value}`} className="flex items-center gap-2 text-fg">
        <input
          id={`${id}-${value}`}
          type="radio"
          name={`${id}-${name}`}
          className="accent-braise"
          checked={checked}
          aria-describedby={`${id}-${value}-hint`}
          onChange={() => onChange(value)}
        />
        {label}
      </label>
      <p id={`${id}-${value}-hint`} className="pl-6 text-[11px] text-muted">
        {hint}
      </p>
    </div>
  )

  return (
    <Dialog
      title={t('vulnerabilities.dismiss.title', { id: v.id })}
      onClose={onClose}
      footer={
        <>
          <button type="button" className={SECONDARY} onClick={onClose}>
            {t('common.cancel')}
          </button>
          <button type="button" className={CONFIRM} disabled={dismiss.isPending} onClick={submit}>
            {t('vulnerabilities.dismiss.action')}
          </button>
        </>
      }
    >
      <div className="flex flex-col gap-4 text-[12px]">
        <p className="text-muted">
          {t('vulnerabilities.dismiss.body')} <DocsLink section="vulnerabilityDismiss" />
        </p>
        <fieldset className="flex flex-col gap-2">
          <legend className="mb-2 font-medium">{t('vulnerabilities.dismiss.reason')}</legend>
          {DISMISSAL_REASONS.map((r) => radio('reason', r, reason === r, setReason, t(`vulnerabilities.dismissal.${r}`), t(`vulnerabilities.dismiss.hints.${r}`)))}
        </fieldset>
        <fieldset className="flex flex-col gap-2">
          <legend className="mb-2 font-medium">{t('vulnerabilities.dismiss.scope')}</legend>
          {radio<Scope>('scope', 'here', scope === 'here', setScope, t('vulnerabilities.dismiss.here'), where)}
          {radio<Scope>('scope', 'everywhere', scope === 'everywhere', setScope, t('vulnerabilities.dismissal.everywhere'), t('vulnerabilities.dismiss.everywhereHint', { package: v.package }))}
        </fieldset>
        <label className="flex flex-col gap-1">
          <span className="font-medium">{t('vulnerabilities.dismiss.note')}</span>
          <textarea className={`${FIELD} min-h-[72px] resize-y`} value={note} maxLength={MAX_NOTE} onChange={(e) => setNote(e.target.value)} />
        </label>
        {dismiss.isError && (
          <p role="alert" className="text-panne">
            {errorText(dismiss.error)}
          </p>
        )}
      </div>
    </Dialog>
  )
}
