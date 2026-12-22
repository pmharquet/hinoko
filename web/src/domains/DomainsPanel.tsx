import { Box, ChartColumn, CornerUpRight, Plug, RefreshCw, Star, Trash2 } from 'lucide-react'
import { type FormEvent, type KeyboardEvent, useId, useState } from 'react'
import { Trans, useTranslation } from 'react-i18next'
import { useProjectContainers } from '../api/containers'
import { refusedNames, useAddDomains, useDomains, useRecheckDomain, useRemoveDomain, useSetDomainTarget, useSetPrimaryDomain } from '../api/domains'
import { useProjects } from '../api/projects'
import type { DomainRefusal, DomainRefusalReason, DomainSummary, ProjectSummary, ServerSummary } from '../api/types'
import { Dialog } from '../components/Dialog'
import { DocsLink } from '../components/DocsLink'
import { LoadState } from '../components/LoadState'
import { Panel } from '../components/Panel'
import { StatusPill } from '../components/StatusPill'
import { useApiError } from '../lib/apiError'
import { domainTone, draftOf, parseTarget, type ProjectService, projectServices, publishedPorts, type PublishedPort, redirectTarget, sameTarget } from '../lib/domains'
import { useFormat } from '../lib/format'
import { BUTTON, CHIP, DANGER, FIELD, ICON_BUTTON, SECONDARY } from '../lib/styles'
import { useNow } from '../lib/useNow'
import { DomainFacts, DomainName, DomainOverlaps, DomainProblems, DomainProxy, ProtectedChip } from './DomainFacts'
import { DomainTraffic } from './DomainTraffic'
import { TargetField } from './TargetField'
import { LimitsChip } from './AccessLimits'
import { HeadersChip, HeadersIgnored } from './ResponseHeaders'

/** The addresses a project is reached at: add several, remove, choose the primary one and each one's port, check again. */
export function DomainsPanel({ project, server }: { project: ProjectSummary; server: ServerSummary | undefined }) {
  const { t } = useTranslation()
  const query = useDomains()
  const domains = query.data?.filter((d) => d.project_id === project.id)
  // The ports the project's containers publish, and its services, suggested as targets.
  const { data: containers } = useProjectContainers(project.id, !!server?.online && project.state !== 'cloning')
  const ports = publishedPorts(containers?.containers)
  const services = projectServices(containers?.containers)

  return (
    <section className="flex flex-col gap-4">
      <h2 className="text-[14px] font-medium">{t('domains.title')}</h2>
      <Panel className="flex flex-col">
        {!domains ? (
          <LoadState query={query} className="px-5 py-4" />
        ) : domains.length === 0 ? (
          <p className="px-5 py-4 text-muted">{t('domains.none')}</p>
        ) : (
          <ul className="flex flex-col">
            {domains.map((d) => (
              <DomainRow key={d.id} domain={d} serverId={project.server_id} ports={ports} services={services} />
            ))}
          </ul>
        )}
        <AddDomains project={project} ports={ports} services={services} />
      </Panel>
    </section>
  )
}

function AddDomains({ project, ports, services }: { project: ProjectSummary; ports: PublishedPort[]; services: ProjectService[] }) {
  const { t } = useTranslation()
  const errorText = useApiError()
  const fieldId = useId()
  const hintId = useId()
  const [names, setNames] = useState('')
  const [draft, setDraft] = useState(draftOf)
  const add = useAddDomains(project.id)
  const target = parseTarget(draft)
  const refused = refusedNames(add.error)
  const ready = !!names.trim() && target !== null && !add.isPending

  const submit = (e?: FormEvent) => {
    e?.preventDefault()
    if (!ready) return
    add.mutate(
      { hostnames: names, ...target },
      {
        onSuccess: () => {
          setNames('')
          setDraft((d) => ({ ...draftOf(), mode: d.mode }))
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
          {t('domainAdd.hint')} <DocsLink section="reverseProxy" />
        </p>
      </div>
      <div className="flex flex-wrap items-end justify-between gap-3">
        <TargetField
          value={draft}
          onChange={(value) => {
            setDraft(value)
            add.reset()
          }}
          ports={ports}
          services={services}
          label={t('domainTarget.optional')}
          note={t('domainTarget.forAll')}
        />
        <button type="submit" className={`${BUTTON} self-end`} disabled={!ready}>
          {add.isPending ? t('domains.adding') : t('common.add')}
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

function DomainRow({ domain, serverId, ports, services }: { domain: DomainSummary; serverId: string; ports: PublishedPort[]; services: ProjectService[] }) {
  const { t } = useTranslation()
  const format = useFormat()
  const errorText = useApiError()
  const now = useNow(30_000)
  const recheck = useRecheckDomain(domain.id)
  const primary = useSetPrimaryDomain(domain.id)
  const [removing, setRemoving] = useState(false)
  const [editingTarget, setEditingTarget] = useState(false)
  const [traffic, setTraffic] = useState(false)
  const trafficId = useId()
  const checkedAt = domain.check?.checked_at
  const { container, redirect } = domain
  const TargetIcon = redirect ? CornerUpRight : container ? Box : Plug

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
          className={`${CHIP} flex max-w-[260px] items-center gap-[6px] ${domain.port === null && !container && !redirect ? 'text-muted' : 'font-mono'}`}
          title={t('domainTarget.edit')}
          aria-label={t('domainTarget.editNamed', { name: domain.hostname })}
          onClick={() => setEditingTarget(true)}
        >
          <TargetIcon className="size-[12px] shrink-0" aria-hidden="true" />
          <span className="truncate">
            {redirect
              ? t('domainTarget.redirectValue', { to: redirectTarget(redirect.to) })
              : container
              ? t('domainTarget.value', { service: container.service, port: container.port })
              : domain.port === null
                ? t('domainTarget.none')
                : t('domainPort.value', { port: domain.port })}
          </span>
        </button>
        {/* Set on an app's answers: a redirect has none. */}
        {!redirect && <HeadersChip domain={domain} />}
        <LimitsChip domain={domain} />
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
          className={`${ICON_BUTTON} aria-expanded:border-braise aria-expanded:text-braise`}
          title={t('domainTraffic.title')}
          aria-label={t('domainTraffic.showNamed', { name: domain.hostname })}
          aria-expanded={traffic}
          aria-controls={traffic ? trafficId : undefined}
          onClick={() => setTraffic((open) => !open)}
        >
          <ChartColumn className="size-[13px]" />
        </button>
        <button
          type="button"
          className={ICON_BUTTON}
          title={t('common.checkNow')}
          aria-label={t('domains.recheckNamed', { name: domain.hostname })}
          disabled={recheck.isPending}
          onClick={() => recheck.mutate()}
        >
          <RefreshCw className={`size-[13px] ${recheck.isPending ? 'animate-spin' : ''}`} />
        </button>
        <button
          type="button"
          className={ICON_BUTTON}
          title={t('common.remove')}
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
      {traffic && (
        <div id={trafficId}>
          <DomainTraffic domain={domain} serverId={serverId} />
        </div>
      )}
      {(recheck.isError || primary.isError) && (
        <p role="alert" className="text-panne">
          {errorText(recheck.error ?? primary.error)}
        </p>
      )}
      {removing && <RemoveDialog domain={domain} onClose={() => setRemoving(false)} />}
      {editingTarget && <TargetDialog domain={domain} ports={ports} services={services} onClose={() => setEditingTarget(false)} />}
    </li>
  )
}

/** Sets, changes or removes where a domain leads: a port of the server, or a container of the project. */
function TargetDialog({ domain, ports, services, onClose }: { domain: DomainSummary; ports: PublishedPort[]; services: ProjectService[]; onClose: () => void }) {
  const { t } = useTranslation()
  const errorText = useApiError()
  const formId = useId()
  const [draft, setDraft] = useState(() => draftOf(domain))
  const save = useSetDomainTarget(domain.id)
  const target = parseTarget(draft)
  const current = { port: domain.port, container: domain.container ?? null, redirect: domain.redirect ?? null }
  const submit = (value: typeof current) => save.mutate(value, { onSuccess: onClose })

  return (
    <Dialog
      title={t('domainTarget.title')}
      onClose={onClose}
      className="max-w-[520px]"
      footer={
        <>
          {(domain.port !== null || domain.container || domain.redirect) && (
            <button type="button" className={`${SECONDARY} mr-auto`} disabled={save.isPending} onClick={() => submit({ port: null, container: null, redirect: null })}>
              {t('domainTarget.clear')}
            </button>
          )}
          <button type="button" className={SECONDARY} onClick={onClose}>
            {t('common.cancel')}
          </button>
          <button type="submit" form={formId} className={`${BUTTON} !self-auto py-[6px] text-[12px]`} disabled={save.isPending || target === null || sameTarget(target, current)}>
            {t('common.save')}
          </button>
        </>
      }
    >
      <form
        id={formId}
        className="flex flex-col gap-4"
        onSubmit={(e) => {
          e.preventDefault()
          if (target) submit(target)
        }}
      >
        <p>
          <Trans i18nKey="domainTarget.body" values={{ name: domain.hostname }} components={{ b: <b className="font-mono font-medium" /> }} />
        </p>
        <TargetField value={draft} onChange={setDraft} ports={ports} services={services} label={t('domainTarget.label')} />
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
      title={t('domains.removeTitle', { name: domain.hostname })}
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
            {t('common.remove')}
          </button>
        </>
      }
    >
      <div className="flex flex-col gap-3">
        <p>
          <Trans i18nKey="domains.removeBody" values={{ name: domain.hostname }} components={{ b: <b className="font-medium" /> }} />
        </p>
        {/* A route of the server's proxy goes with it; otherwise the server is left as it is. */}
        <p>{domain.proxy === 'published' ? t('domains.removeServed') : t('domains.removeKept')}</p>
      </div>
      {remove.isError && (
        <p role="alert" className="mt-3 text-panne">
          {errorText(remove.error)}
        </p>
      )}
    </Dialog>
  )
}
