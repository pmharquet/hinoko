import { RefreshCw, Star, Trash2 } from 'lucide-react'
import { type FormEvent, useId, useState } from 'react'
import { Trans, useTranslation } from 'react-i18next'
import { useAddDomain, useDomains, useRecheckDomain, useRemoveDomain, useSetPrimaryDomain } from '../api/domains'
import type { DomainSummary, ProjectSummary } from '../api/types'
import { Dialog } from '../components/Dialog'
import { Panel } from '../components/Panel'
import { StatusPill } from '../components/StatusPill'
import { useApiError } from '../lib/apiError'
import { domainTone } from '../lib/domains'
import { useFormat } from '../lib/format'
import { BUTTON, DANGER, FIELD, SECONDARY } from '../lib/styles'
import { useNow } from '../lib/useNow'
import { DomainFacts, DomainProblems } from './DomainFacts'

/** The addresses a project is reached at: add, remove, choose the primary one, check again. */
export function DomainsPanel({ project }: { project: ProjectSummary }) {
  const { t } = useTranslation()
  const { data: all, isPending } = useDomains()
  const domains = all?.filter((d) => d.project_id === project.id) ?? []

  return (
    <section className="flex flex-col gap-4">
      <h2 className="text-[14px] font-medium">{t('domains.title')}</h2>
      <Panel className="flex flex-col">
        {isPending ? (
          <p className="px-5 py-4 text-muted">{t('common.loading')}</p>
        ) : domains.length === 0 ? (
          <p className="px-5 py-4 text-muted">{t('domains.none')}</p>
        ) : (
          <ul className="flex flex-col">
            {domains.map((d) => (
              <DomainRow key={d.id} domain={d} />
            ))}
          </ul>
        )}
        <AddDomain project={project} />
      </Panel>
    </section>
  )
}

function AddDomain({ project }: { project: ProjectSummary }) {
  const { t } = useTranslation()
  const errorText = useApiError()
  const fieldId = useId()
  const [hostname, setHostname] = useState('')
  const add = useAddDomain(project.id)

  const submit = (e: FormEvent) => {
    e.preventDefault()
    if (hostname.trim()) add.mutate(hostname.trim(), { onSuccess: () => setHostname('') })
  }

  return (
    <form onSubmit={submit} className="flex flex-col gap-2 border-t border-line px-5 py-4 first:border-t-0">
      <label htmlFor={fieldId} className="text-[12px] text-muted">
        {t('domains.hostname')}
      </label>
      <div className="flex flex-wrap gap-2">
        <input
          id={fieldId}
          className={`${FIELD} min-w-0 flex-1 basis-[220px]`}
          value={hostname}
          placeholder={t('domains.placeholder')}
          inputMode="url"
          autoComplete="off"
          autoCapitalize="none"
          spellCheck={false}
          maxLength={253}
          onChange={(e) => {
            setHostname(e.target.value)
            add.reset()
          }}
        />
        <button type="submit" className={`${BUTTON} self-auto`} disabled={!hostname.trim() || add.isPending}>
          {add.isPending ? t('domains.adding') : t('domains.add')}
        </button>
      </div>
      {add.isError && (
        <p role="alert" className="text-panne">
          {errorText(add.error)}
        </p>
      )}
    </form>
  )
}

function DomainRow({ domain }: { domain: DomainSummary }) {
  const { t } = useTranslation()
  const format = useFormat()
  const errorText = useApiError()
  const now = useNow(30_000)
  const recheck = useRecheckDomain(domain.id)
  const primary = useSetPrimaryDomain(domain.id)
  const [removing, setRemoving] = useState(false)
  const checkedAt = domain.check?.checked_at

  return (
    <li className="flex flex-col gap-2 border-t border-line px-5 py-[13px] first:border-t-0">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
        <a
          href={`https://${domain.hostname}`}
          target="_blank"
          rel="noreferrer noopener"
          className="min-w-0 truncate font-mono text-[13px] font-medium hover:text-braise"
        >
          {domain.hostname}
        </a>
        {domain.primary && <span className="rounded-md border border-line px-[6px] py-[1px] text-[11px] text-muted">{t('domains.primary')}</span>}
        <StatusPill tone={domainTone(domain.status)} flame>
          {t(`domainStatus.${domain.status}`)}
        </StatusPill>
        <span className="flex-1" />
        {checkedAt && (
          <time dateTime={checkedAt} title={format.dateTime(checkedAt)} className="text-[11px] text-muted">
            {t('domains.checkedAgo', { ago: format.ago(checkedAt, now) })}
          </time>
        )}
        {!domain.primary && (
          <button
            type="button"
            className={`${SECONDARY} grid size-7 place-items-center p-0`}
            title={t('domains.makePrimary')}
            aria-label={t('domains.makePrimaryNamed', { name: domain.hostname })}
            disabled={primary.isPending}
            onClick={() => primary.mutate()}
          >
            <Star className="size-[13px]" />
          </button>
        )}
        <button
          type="button"
          className={`${SECONDARY} grid size-7 place-items-center p-0`}
          title={t('domains.recheck')}
          aria-label={t('domains.recheckNamed', { name: domain.hostname })}
          disabled={recheck.isPending}
          onClick={() => recheck.mutate()}
        >
          <RefreshCw className={`size-[13px] ${recheck.isPending ? 'animate-spin' : ''}`} />
        </button>
        <button
          type="button"
          className={`${SECONDARY} grid size-7 place-items-center p-0`}
          title={t('domains.remove')}
          aria-label={t('domains.removeNamed', { name: domain.hostname })}
          onClick={() => setRemoving(true)}
        >
          <Trash2 className="size-[13px]" />
        </button>
      </div>
      <DomainFacts domain={domain} />
      <DomainProblems domain={domain} />
      {(recheck.isError || primary.isError) && (
        <p role="alert" className="text-panne">
          {errorText(recheck.error ?? primary.error)}
        </p>
      )}
      {removing && <RemoveDialog domain={domain} onClose={() => setRemoving(false)} />}
    </li>
  )
}

function RemoveDialog({ domain, onClose }: { domain: DomainSummary; onClose: () => void }) {
  const { t } = useTranslation()
  const errorText = useApiError()
  const remove = useRemoveDomain(domain.id)
  return (
    <Dialog
      title={t('domains.removeTitle')}
      onClose={onClose}
      className="max-w-[460px]"
      footer={
        <>
          <button type="button" className={SECONDARY} onClick={onClose}>
            {t('common.cancel')}
          </button>
          <button
            type="button"
            className={DANGER}
            disabled={remove.isPending}
            // Not `mutate`'s own callbacks: the live event removes the domain, and this dialog with it, before they would run.
            onClick={() => remove.mutateAsync().then(onClose, () => {})}
          >
            {t('domains.removeConfirm')}
          </button>
        </>
      }
    >
      <p>
        <Trans i18nKey="domains.removeBody" values={{ name: domain.hostname }} components={{ b: <b className="font-medium" /> }} />
      </p>
      {remove.isError && (
        <p role="alert" className="mt-3 text-panne">
          {errorText(remove.error)}
        </p>
      )}
    </Dialog>
  )
}
