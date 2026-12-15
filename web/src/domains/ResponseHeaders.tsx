import { ListPlus, Plus, Trash2, TriangleAlert } from 'lucide-react'
import { useId, useRef, useState } from 'react'
import { Trans, useTranslation } from 'react-i18next'
import { HttpError } from '../api/auth'
import { useSetDomainHeaders } from '../api/domains'
import { useProjects } from '../api/projects'
import { useProxy } from '../api/proxy'
import type { DomainSummary, ResponseHeader } from '../api/types'
import { Dialog } from '../components/Dialog'
import { DocsLink } from '../components/DocsLink'
import { useApiError } from '../lib/apiError'
import { CHIP, CONFIRM, FIELD, ICON_BUTTON, SECONDARY } from '../lib/styles'

/** Most headers per domain (`MAX_RESPONSE_HEADERS` of the protocol). */
const MAX_HEADERS = 20

/** What the hub says is wrong with which field: the codes naming a header's name, and the one naming its value. */
const NAME_ERRORS = new Set(['invalid_header_name', 'reserved_header', 'duplicate_header'])
const VALUE_ERRORS = new Set(['invalid_header_value'])

/** The chip of a domain row showing how many response headers it sets, and the dialog it opens. */
export function HeadersChip({ domain }: { domain: DomainSummary }) {
  const { t } = useTranslation()
  const [editing, setEditing] = useState(false)
  const count = domain.headers.length
  return (
    <>
      <button
        type="button"
        className={`${CHIP} flex items-center gap-[6px] ${count === 0 ? 'text-muted' : ''}`}
        title={t('domainHeaders.edit')}
        aria-label={t('domainHeaders.editNamed', { name: domain.hostname })}
        onClick={() => setEditing(true)}
      >
        <ListPlus className="size-[12px]" aria-hidden="true" />
        {count === 0 ? t('domainHeaders.chipNone') : t('domainHeaders.chipCount', { count })}
      </button>
      {editing && <HeadersDialog domain={domain} onClose={() => setEditing(false)} />}
    </>
  )
}

/** A line under a domain with headers its server's agent is too old to set: it is served without them. */
export function HeadersIgnored({ domain }: { domain: DomainSummary }) {
  const { t } = useTranslation()
  const { data: projects = [] } = useProjects()
  const serverId = projects.find((p) => p.id === domain.project_id)?.server_id
  const { data: proxy } = useProxy(serverId ?? '')
  if (!serverId || domain.headers.length === 0 || domain.redirect || domain.proxy !== 'published' || !proxy?.headers_unsupported) return null
  return (
    <p className="flex items-start gap-2 text-[11.5px] text-attention">
      <TriangleAlert className="mt-[2px] size-[12px] shrink-0" aria-hidden="true" />
      <span>{t('domainHeaders.unsupported')}</span>
    </p>
  )
}

interface Row extends ResponseHeader {
  key: number
}

/** The list of a domain's response headers, edited all at once. */
function HeadersDialog({ domain, onClose }: { domain: DomainSummary; onClose: () => void }) {
  const { t } = useTranslation()
  const errorText = useApiError()
  const formId = useId()
  const next = useRef(domain.headers.length)
  const [rows, setRows] = useState<Row[]>(() => domain.headers.map((h, key) => ({ ...h, key })))
  const save = useSetDomainHeaders(domain.id)

  const change = (key: number, patch: Partial<ResponseHeader>) => {
    setRows((rows) => rows.map((r) => (r.key === key ? { ...r, ...patch } : r)))
    save.reset()
  }
  const add = () => {
    setRows((rows) => [...rows, { key: next.current++, name: '', value: '' }])
    save.reset()
  }
  const remove = (key: number) => {
    setRows((rows) => rows.filter((r) => r.key !== key))
    save.reset()
  }

  // The field the hub's refusal is about, found by the name it quotes.
  const error = save.error instanceof HttpError ? save.error : null
  const quoted = error?.detail?.trim().toLowerCase()
  const refused = (row: Row, codes: Set<string>) => !!error && codes.has(error.message) && row.name.trim().toLowerCase().startsWith(quoted ?? '\0')
  const sent = rows.map(({ name, value }) => ({ name: name.trim(), value: value.trim() })).filter((h) => h.name || h.value)
  const same = JSON.stringify(sent) === JSON.stringify(domain.headers)

  return (
    <Dialog
      title={t('domainHeaders.title')}
      onClose={onClose}
      className="max-w-[640px]"
      footer={
        <>
          <button type="button" className={SECONDARY} onClick={onClose}>
            {t('common.cancel')}
          </button>
          <button type="submit" form={formId} className={CONFIRM} disabled={save.isPending || same}>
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
          if (!same) save.mutate(sent, { onSuccess: onClose })
        }}
      >
        <p>
          <Trans i18nKey="domainHeaders.body" values={{ name: domain.hostname }} components={{ b: <b className="font-mono font-medium" /> }} />{' '}
          <DocsLink section="responseHeaders" />
        </p>
        {rows.length === 0 ? (
          <p className="text-muted">{t('domainHeaders.none')}</p>
        ) : (
          <ul className="flex flex-col gap-3">
            {rows.map((row) => (
              <li key={row.key} className="grid grid-cols-[minmax(0,1fr)_auto] items-start gap-2 sm:grid-cols-[minmax(0,2fr)_minmax(0,3fr)_auto]">
                <input
                  className={`${FIELD} min-w-0 font-mono text-[12.5px]`}
                  value={row.name}
                  aria-label={t('domainHeaders.nameLabel')}
                  placeholder={t('domainHeaders.namePlaceholder')}
                  aria-invalid={refused(row, NAME_ERRORS)}
                  autoComplete="off"
                  autoCapitalize="none"
                  spellCheck={false}
                  onChange={(e) => change(row.key, { name: e.target.value })}
                />
                <button type="button" className={`${ICON_BUTTON} mt-[6px] sm:order-last`} title={t('domainHeaders.remove')} aria-label={t('domainHeaders.remove')} onClick={() => remove(row.key)}>
                  <Trash2 className="size-[13px]" />
                </button>
                <input
                  className={`${FIELD} col-span-2 min-w-0 font-mono text-[12.5px] sm:col-span-1`}
                  value={row.value}
                  aria-label={t('domainHeaders.valueLabel')}
                  placeholder={t('domainHeaders.valuePlaceholder')}
                  aria-invalid={refused(row, VALUE_ERRORS)}
                  autoComplete="off"
                  autoCapitalize="none"
                  spellCheck={false}
                  onChange={(e) => change(row.key, { value: e.target.value })}
                />
              </li>
            ))}
          </ul>
        )}
        <div>
          <button type="button" className={`${SECONDARY} flex items-center gap-[6px]`} disabled={rows.length >= MAX_HEADERS} onClick={add}>
            <Plus className="size-[12px]" aria-hidden="true" />
            {t('domainHeaders.add')}
          </button>
        </div>
        <p className="text-[11.5px] text-muted">{t('domainHeaders.hint')}</p>
        {domain.proxy !== 'published' && <p className="text-[11.5px] text-muted">{t('domainHeaders.notServed')}</p>}
        {save.isError && (
          <p role="alert" className="text-panne">
            {errorText(save.error)}
          </p>
        )}
      </form>
    </Dialog>
  )
}
