import { Plug, RefreshCw, Star, Trash2 } from 'lucide-react'
import { type FormEvent, type KeyboardEvent, useId, useState } from 'react'
import { Trans, useTranslation } from 'react-i18next'
import { useProjectContainers } from '../api/containers'
import { refusedNames, useAddDomains, useDomains, useRecheckDomain, useRemoveDomain, useSetDomainPort, useSetPrimaryDomain } from '../api/domains'
import { useProjects } from '../api/projects'
import type { DomainRefusal, DomainRefusalReason, DomainSummary, ProjectSummary, ServerSummary } from '../api/types'
import { Dialog } from '../components/Dialog'
import { Panel } from '../components/Panel'
import { StatusPill } from '../components/StatusPill'
import { useApiError } from '../lib/apiError'
import { domainTone, parsePort, publishedPorts, type PublishedPort } from '../lib/domains'
import { useFormat } from '../lib/format'
import { BUTTON, CHIP, DANGER, FIELD, ICON_BUTTON, SECONDARY } from '../lib/styles'
import { useNow } from '../lib/useNow'
import { DomainFacts, DomainName, DomainOverlaps, DomainProblems, DomainProxy, ProtectedChip } from './DomainFacts'
import { PortField } from './PortField'
import { HeadersChip, HeadersIgnored } from './ResponseHeaders'

/** The addresses a project is reached at: add several, remove, choose the primary one and each one's port, check again. */
export function DomainsPanel({ project, server }: { project: ProjectSummary; server: ServerSummary | undefined }) {
  const { t } = useTranslation()
  const { data: all, isPending } = useDomains()
  const domains = all?.filter((d) => d.project_id === project.id) ?? []
  // The ports the project's containers publish, suggested as targets.
  const { data: containers } = useProjectContainers(project.id, !!server?.online && project.state !== 'cloning')
  const ports = publishedPorts(containers?.containers)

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
              <DomainRow key={d.id} domain={d} ports={ports} />
            ))}
          </ul>
        )}
        <AddDomains project={project} ports={ports} />
      </Panel>
    </section>
  )
}

function AddDomains({ project, ports }: { project: ProjectSummary; ports: PublishedPort[] }) {
  const { t } = useTranslation()
  const errorText = useApiError()
  const fieldId = useId()
  const hintId = useId()
  const [names, setNames] = useState('')
  const [port, setPort] = useState('')
  const add = useAddDomains(project.id)
  const parsedPort = parsePort(port)
  const refused = refusedNames(add.error)
  const ready = !!names.trim() && !Number.isNaN(parsedPort) && !add.isPending

  const submit = (e?: FormEvent) => {
    e?.preventDefault()
    if (!ready) return
    add.mutate(
      { hostnames: names, port: parsedPort },
      {
        onSuccess: () => {
          setNames('')
          setPort('')
        },
      },
    )
  }
  // Enter adds, Shift+Enter goes to a new line (pasted lists keep theirs).
  const onKeyDown = (e: KeyboardEvent<HTMLTextAreaElement>) => {
    if (e.key === 'Enter' && !e.shiftKey && !e.nativeEvent.isComposing) {
      e.preventDefault()
      submit()
    }
  }

  return (
    <form onSubmit={submit} className="flex flex-col gap-3 border-t border-line px-5 py-4 first:border-t-0">
      <div className="flex flex-col gap-1">
        <label htmlFor={fieldId} className="text-[12px] text-muted">
          {t('domainAdd.label')}
        </label>
        <textarea
          id={fieldId}
          className={`${FIELD} min-h-[64px] resize-y font-mono text-[12.5px]`}
          rows={2}
          value={names}
          placeholder={t('domainAdd.placeholder')}
          autoComplete="off"
          autoCapitalize="none"
          spellCheck={false}
          aria-describedby={hintId}
          aria-invalid={!!refused}
          onKeyDown={onKeyDown}
          onChange={(e) => {
            setNames(e.target.value)
            add.reset()
          }}
        />
        <p id={hintId} className="text-[11px] text-muted">
          {t('domainAdd.hint')}
        </p>
      </div>
      <div className="flex flex-wrap items-end justify-between gap-3">
        <PortField
          value={port}
          onChange={(value) => {
            setPort(value)
            add.reset()
          }}
          suggestions={ports}
          label={t('domainPort.optional')}
          note={t('domainPort.forAll')}
        />
        <button type="submit" className={`${BUTTON} self-end`} disabled={!ready}>
          {add.isPending ? t('domains.adding') : t('domains.add')}
        </button>
      </div>
      {refused ? (
        <Refused refused={refused} projectId={project.id} />
      ) : (
        add.isError && (
          <p role="alert" className="text-panne">
            {errorText(add.error)}
          </p>
        )
      )}
    </form>
  )
}

/** The message of each reason a name is refused for (`taken` names the project). */
const REASON = {
  invalid: 'domainAdd.reason.invalid',
  wildcard_misplaced: 'domainAdd.reason.wildcardMisplaced',
  wildcard_too_broad: 'domainAdd.reason.wildcardTooBroad',
  taken: 'domainAdd.reason.taken',
  too_many: 'domainAdd.reason.tooMany',
} as const satisfies Record<DomainRefusalReason, string>

/** Why each name of a refused list was refused; nothing was added. */
function Refused({ refused, projectId }: { refused: DomainRefusal[]; projectId: string }) {
  const { t } = useTranslation()
  const { data: projects = [] } = useProjects()
  const reason = (r: DomainRefusal) => {
    if (r.reason !== 'taken') return t(REASON[r.reason])
    const owner = r.project_id === projectId ? t('domainAdd.thisProject') : (projects.find((p) => p.id === r.project_id)?.name ?? t('domainAdd.anotherProject'))
    return t(REASON.taken, { project: owner })
  }
  return (
    <div role="alert" className="flex flex-col gap-1 text-[12px] text-panne">
      <p>{t('domainAdd.refused', { count: refused.length })}</p>
      <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-[2px]">
        {refused.map((r) => (
          <div key={r.hostname} className="contents">
            <dt className="max-w-[260px] truncate font-mono" title={r.hostname}>
              {r.hostname}
            </dt>
            <dd>{reason(r)}</dd>
          </div>
        ))}
      </dl>
    </div>
  )
}

function DomainRow({ domain, ports }: { domain: DomainSummary; ports: PublishedPort[] }) {
  const { t } = useTranslation()
  const format = useFormat()
  const errorText = useApiError()
  const now = useNow(30_000)
  const recheck = useRecheckDomain(domain.id)
  const primary = useSetPrimaryDomain(domain.id)
  const [removing, setRemoving] = useState(false)
  const [editingPort, setEditingPort] = useState(false)
  const checkedAt = domain.check?.checked_at

  return (
    <li className="flex flex-col gap-2 border-t border-line px-5 py-[13px] first:border-t-0">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
        <DomainName hostname={domain.hostname} />
        {domain.primary && <span className="rounded-md border border-line px-[6px] py-[1px] text-[11px] text-muted">{t('domains.primary')}</span>}
        <ProtectedChip shown={domain.protected} />
        <StatusPill tone={domainTone(domain.status)} flame>
          {t(`domainStatus.${domain.status}`)}
        </StatusPill>
        <button
          type="button"
          className={`${CHIP} flex items-center gap-[6px] ${domain.port === null ? 'text-muted' : 'font-mono'}`}
          title={t('domainPort.edit')}
          aria-label={t('domainPort.editNamed', { name: domain.hostname })}
          onClick={() => setEditingPort(true)}
        >
          <Plug className="size-[12px]" aria-hidden="true" />
          {domain.port === null ? t('domainPort.none') : t('domainPort.value', { port: domain.port })}
        </button>
        <HeadersChip domain={domain} />
        <span className="flex-1" />
        {checkedAt && (
          <time dateTime={checkedAt} title={format.dateTime(checkedAt)} className="text-[11px] text-muted">
            {t('domains.checkedAgo', { ago: format.ago(checkedAt, now) })}
          </time>
        )}
        {!domain.primary && (
          <button
            type="button"
            className={ICON_BUTTON}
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
          className={ICON_BUTTON}
          title={t('domains.recheck')}
          aria-label={t('domains.recheckNamed', { name: domain.hostname })}
          disabled={recheck.isPending}
          onClick={() => recheck.mutate()}
        >
          <RefreshCw className={`size-[13px] ${recheck.isPending ? 'animate-spin' : ''}`} />
        </button>
        <button
          type="button"
          className={ICON_BUTTON}
          title={t('domains.remove')}
          aria-label={t('domains.removeNamed', { name: domain.hostname })}
          onClick={() => setRemoving(true)}
        >
          <Trash2 className="size-[13px]" />
        </button>
      </div>
      <DomainFacts domain={domain} />
      <DomainProblems domain={domain} />
      <DomainOverlaps domain={domain} />
      <DomainProxy domain={domain} />
      <HeadersIgnored domain={domain} />
      {(recheck.isError || primary.isError) && (
        <p role="alert" className="text-panne">
          {errorText(recheck.error ?? primary.error)}
        </p>
      )}
      {removing && <RemoveDialog domain={domain} onClose={() => setRemoving(false)} />}
      {editingPort && <PortDialog domain={domain} ports={ports} onClose={() => setEditingPort(false)} />}
    </li>
  )
}

/** Sets, changes or removes the port a domain leads to. */
function PortDialog({ domain, ports, onClose }: { domain: DomainSummary; ports: PublishedPort[]; onClose: () => void }) {
  const { t } = useTranslation()
  const errorText = useApiError()
  const formId = useId()
  const [port, setPort] = useState(domain.port === null ? '' : String(domain.port))
  const save = useSetDomainPort(domain.id)
  const parsed = parsePort(port)
  const submit = (value: number | null) => save.mutate(value, { onSuccess: onClose })

  return (
    <Dialog
      title={t('domainPort.title')}
      onClose={onClose}
      className="max-w-[480px]"
      footer={
        <>
          {domain.port !== null && (
            <button type="button" className={`${SECONDARY} mr-auto`} disabled={save.isPending} onClick={() => submit(null)}>
              {t('domainPort.clear')}
            </button>
          )}
          <button type="button" className={SECONDARY} onClick={onClose}>
            {t('common.cancel')}
          </button>
          <button type="submit" form={formId} className={`${BUTTON} !self-auto py-[6px] text-[12px]`} disabled={save.isPending || Number.isNaN(parsed) || parsed === domain.port}>
            {t('domainPort.save')}
          </button>
        </>
      }
    >
      <form
        id={formId}
        className="flex flex-col gap-4"
        onSubmit={(e) => {
          e.preventDefault()
          if (!Number.isNaN(parsed)) submit(parsed)
        }}
      >
        <p>
          <Trans i18nKey="domainPort.body" values={{ name: domain.hostname }} components={{ b: <b className="font-mono font-medium" /> }} />
        </p>
        <PortField value={port} onChange={setPort} suggestions={ports} label={t('domainPort.label')} />
        {save.isError && (
          <p role="alert" className="text-panne">
            {errorText(save.error)}
          </p>
        )}
      </form>
    </Dialog>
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
