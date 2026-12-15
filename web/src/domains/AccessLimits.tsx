import type { TFunction } from 'i18next'
import { ShieldCheck, TriangleAlert } from 'lucide-react'
import { useEffect, useId, useState } from 'react'
import { Trans, useTranslation } from 'react-i18next'
import { HttpError } from '../api/auth'
import { useLimitsLockout, useSetDomainLimits } from '../api/domains'
import { useProjects } from '../api/projects'
import { useProxy } from '../api/proxy'
import type { DomainLimits, DomainSummary } from '../api/types'
import { Dialog } from '../components/Dialog'
import { DocsLink } from '../components/DocsLink'
import { useApiError } from '../lib/apiError'
import { CHIP, CONFIRM, FIELD, SECONDARY } from '../lib/styles'

/** Largest request size limit, in MB (`MAX_REQUEST_MB` of the protocol). */
const MAX_REQUEST_MB = 10240

/** What the hub says is wrong with the addresses. */
const ADDRESS_ERRORS = new Set(['invalid_addresses', 'too_many_addresses'])

/** What a domain's chip says of its limits: the number of allowed addresses, the request size, or none. */
function chipText(limits: DomainLimits, t: TFunction): string {
  const parts = []
  if (limits.allowed.length > 0) parts.push(t('domainLimits.chipAddresses', { count: limits.allowed.length }))
  if (limits.max_request_mb !== null) parts.push(t('domainLimits.chipSize', { mb: limits.max_request_mb }))
  return parts.length > 0 ? parts.join(' · ') : t('domainLimits.chipNone')
}

/** The chip of a domain row showing its access limits, and the dialog it opens. */
export function LimitsChip({ domain }: { domain: DomainSummary }) {
  const { t } = useTranslation()
  const [editing, setEditing] = useState(false)
  const none = domain.limits.allowed.length === 0 && domain.limits.max_request_mb === null
  return (
    <>
      <button
        type="button"
        className={`${CHIP} flex items-center gap-[6px] ${none ? 'text-muted' : ''}`}
        title={t('domainLimits.edit')}
        aria-label={t('domainLimits.editNamed', { name: domain.hostname })}
        onClick={() => setEditing(true)}
      >
        <ShieldCheck className="size-[12px]" aria-hidden="true" />
        {chipText(domain.limits, t)}
      </button>
      {editing && <LimitsDialog domain={domain} onClose={() => setEditing(false)} />}
    </>
  )
}

/** The addresses typed, one per line or separated by commas or spaces. */
function addressList(text: string): string[] {
  return text.split(/[\s,]+/).filter(Boolean)
}

/** A domain's allowed addresses and request size limit, edited together. */
function LimitsDialog({ domain, onClose }: { domain: DomainSummary; onClose: () => void }) {
  const { t } = useTranslation()
  const errorText = useApiError()
  const id = useId()
  const [addresses, setAddresses] = useState(domain.limits.allowed.join('\n'))
  const [size, setSize] = useState(domain.limits.max_request_mb === null ? '' : String(domain.limits.max_request_mb))
  const save = useSetDomainLimits(domain.id)
  const { data: projects = [] } = useProjects()
  const serverId = projects.find((p) => p.id === domain.project_id)?.server_id
  const { data: proxy } = useProxy(serverId ?? '')

  const sizeValue = size.trim() === '' ? null : Number(size)
  const sizeValid = sizeValue === null || (Number.isInteger(sizeValue) && sizeValue >= 1 && sizeValue <= MAX_REQUEST_MB)
  const sent: DomainLimits = { allowed: addressList(addresses), max_request_mb: sizeValid ? sizeValue : null }
  // Its agent cannot apply the limits typed: the proxy closes the domain to
  // everyone. Saved without limits, the domain is served again.
  const unsupported =
    !!serverId &&
    domain.proxy === 'published' &&
    !!proxy?.limits_unsupported &&
    (sent.allowed.length > 0 || sent.max_request_mb !== null)
  const same = JSON.stringify(sent) === JSON.stringify(domain.limits)
  const addressError = save.error instanceof HttpError && ADDRESS_ERRORS.has(save.error.message)
  // The page is served from this domain: once the list stops changing, the hub tells whether it would refuse this very visitor.
  const here = window.location.hostname.toLowerCase() === domain.hostname.toLowerCase()
  const typed = sent.allowed.join('\n')
  const [settled, setSettled] = useState(typed)
  useEffect(() => {
    const timer = setTimeout(() => setSettled(typed), 400)
    return () => clearTimeout(timer)
  }, [typed])
  const asking = here && settled === typed && sent.allowed.length > 0
  const lockout = useLimitsLockout(domain.id, sent.allowed, asking)
  const refused = asking ? lockout.data?.refused : null
  const cdn = domain.check?.cdn ? t(`cdn.${domain.check.cdn}`) : null

  return (
    <Dialog
      title={t('domainLimits.title')}
      onClose={onClose}
      className="max-w-[560px]"
      footer={
        <>
          <button type="button" className={SECONDARY} onClick={onClose}>
            {t('common.cancel')}
          </button>
          <button type="submit" form={`${id}-form`} className={CONFIRM} disabled={save.isPending || same || !sizeValid}>
            {t('common.save')}
          </button>
        </>
      }
    >
      <form
        id={`${id}-form`}
        className="flex flex-col gap-4"
        onSubmit={(e) => {
          e.preventDefault()
          if (!same && sizeValid) save.mutate(sent, { onSuccess: onClose })
        }}
      >
        <p>
          <Trans i18nKey="domainLimits.body" values={{ name: domain.hostname }} components={{ b: <b className="font-mono font-medium" /> }} />
        </p>
        <div className="flex flex-col gap-1">
          <label htmlFor={`${id}-addresses`} className="text-[11px] text-muted">
            {t('domainLimits.addressesLabel')}
          </label>
          <textarea
            id={`${id}-addresses`}
            className={`${FIELD} min-h-[88px] resize-y font-mono text-[12px]`}
            rows={4}
            value={addresses}
            placeholder={'203.0.113.7\n198.51.100.0/24\n2001:db8::/32'}
            autoComplete="off"
            autoCapitalize="none"
            spellCheck={false}
            aria-invalid={!!addressError}
            aria-describedby={`${id}-addresses-hint`}
            onChange={(e) => {
              setAddresses(e.target.value)
              save.reset()
            }}
          />
          <p id={`${id}-addresses-hint`} className="text-[11px] text-muted">
            {t('domainLimits.addressesHint')}
          </p>
        </div>
        <div className="flex flex-col gap-1">
          <label htmlFor={`${id}-size`} className="text-[11px] text-muted">
            {t('domainLimits.sizeLabel')}
          </label>
          <div className="flex items-center gap-2">
            <input
              id={`${id}-size`}
              className={`${FIELD} w-32`}
              type="number"
              inputMode="numeric"
              min={1}
              max={MAX_REQUEST_MB}
              step={1}
              value={size}
              aria-invalid={!sizeValid}
              aria-describedby={`${id}-size-hint`}
              onChange={(e) => {
                setSize(e.target.value)
                save.reset()
              }}
            />
            <span className="text-[12px] text-muted">{t('domainLimits.sizeUnit')}</span>
          </div>
          <p id={`${id}-size-hint`} className={`text-[11px] ${sizeValid ? 'text-muted' : 'text-panne'}`}>
            {sizeValid ? t('domainLimits.sizeHint') : t('errors.invalid_request_size')}
          </p>
        </div>
        {refused && (
          <p role="status" className="flex items-start gap-2 text-[11.5px] text-attention">
            <TriangleAlert className="mt-[2px] size-[12px] shrink-0" aria-hidden="true" />
            <span>{t('domainLimits.lockout', { address: refused })}</span>
          </p>
        )}
        {unsupported && (
          <p className="flex items-start gap-2 text-[11.5px] text-attention">
            <TriangleAlert className="mt-[2px] size-[12px] shrink-0" aria-hidden="true" />
            <span>{t('domainLimits.unsupported')}</span>
          </p>
        )}
        <ul className="flex flex-col gap-1 text-[11.5px] text-muted">
          {cdn && <li>{t('domainLimits.cdn', { cdn })}</li>}
          <li>
            {t('domainLimits.checks')}{' '}
            <DocsLink section="domainLimits" />
          </li>
          {domain.proxy !== 'published' && <li>{t('domainLimits.notServed')}</li>}
        </ul>
        {save.isError && (
          <p role="alert" className="text-panne">
            {errorText(save.error)}
          </p>
        )}
      </form>
    </Dialog>
  )
}
