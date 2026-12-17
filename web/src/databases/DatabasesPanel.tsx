import { ArrowDown, ArrowUp, ChevronLeft, ChevronRight, Database } from 'lucide-react'
import { type FormEvent, type ReactNode, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { HttpError } from '../api/auth'
import { useDatabaseLogin, useDatabaseQuery, useDatabaseRead, useProjectDatabases } from '../api/databases'
import type { DatabaseAsk, DatabaseSource, DatabaseTable, ProjectSummary, QueryResult, ServerSummary } from '../api/types'
import { DocsLink } from '../components/DocsLink'
import { Dropdown } from '../components/Dropdown'
import { Panel } from '../components/Panel'
import { useApiError } from '../lib/apiError'
import { useFormat } from '../lib/format'
import { BUTTON, CHIP, CODE, FIELD, ICON_BUTTON, SECONDARY } from '../lib/styles'

const ENGINES = { postgres: 'PostgreSQL', mysql: 'MySQL', mariadb: 'MariaDB', sqlite: 'SQLite' }
/** Rows of a page of a table, as the hub sends them. */
const PAGE = 100

const where = (s: DatabaseSource) => (s.location.kind === 'container' ? s.location.container : s.location.path)

/** The project's databases: its database containers and SQLite files, browsed read-only. */
export function DatabasesPanel({ project, server }: { project: ProjectSummary; server: ServerSummary | undefined }) {
  const { t } = useTranslation()
  const errorText = useApiError()
  const online = !!server?.online
  const { data, error, isPending } = useProjectDatabases(project.id, online && project.state === 'ready')
  const [open, setOpen] = useState<string>()

  let body: ReactNode
  if (!online) body = <p className="px-5 py-4 text-muted">{t('errors.server_offline')}</p>
  else if (error)
    body = (
      <p role="alert" className="px-5 py-4 text-panne">
        {errorText(error)}
      </p>
    )
  else if (isPending) body = <p className="px-5 py-4 text-muted">{t('common.loading')}</p>
  else if (data.sources.length === 0) body = <p className="px-5 py-4 text-muted">{t('databases.empty')}</p>
  else
    body = (
      <ul className="flex flex-col">
        {data.sources.map((s) => (
          <Source key={where(s)} project={project} source={s} open={open === where(s)} onToggle={() => setOpen(open === where(s) ? undefined : where(s))} />
        ))}
        {data.truncated && <li className="border-t border-line px-5 py-3 text-[11.5px] text-muted">{t('databases.truncated')}</li>}
      </ul>
    )

  return (
    <section className="flex flex-col gap-4">
      <div className="flex items-center gap-3">
        <h2 className="text-[14px] font-medium">{t('databases.title')}</h2>
        <DocsLink section="databases" />
      </div>
      <Panel>{body}</Panel>
    </section>
  )
}

function Source({ project, source, open, onToggle }: { project: ProjectSummary; source: DatabaseSource; open: boolean; onToggle: () => void }) {
  const { t } = useTranslation()
  const format = useFormat()
  const login = useDatabaseLogin(project.id)
  const { location } = source
  const container = location.kind === 'container' ? location.container : null
  const place = location.kind === 'file' ? location.path.slice(project.path.replace(/\/$/, '').length + 1) : location.container
  const facts = [ENGINES[source.engine], source.version, source.size !== null && format.bytes(source.size)].filter(Boolean).join(' · ')
  const ready = source.status === 'ready'
  const asksLogin = source.status === 'login_missing' || source.status === 'login_refused'
  return (
    <li className="border-t border-line first:border-t-0">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 px-5 py-[11px]">
        <Database aria-hidden="true" className="size-[14px] shrink-0 text-muted" />
        <div className="min-w-0 flex-1">
          <p className="truncate font-mono text-[12px]" title={place}>
            {place}
          </p>
          <p className="truncate text-[11px] text-muted">{facts}</p>
        </div>
        {container && source.saved_login && (
          <button type="button" className={SECONDARY} disabled={login.isPending} onClick={() => login.mutate({ container, user: '', password: null })}>
            {t('databases.forgetLogin')}
          </button>
        )}
        {ready ? (
          <button type="button" className={SECONDARY} aria-expanded={open} onClick={onToggle}>
            {t('databases.browse')}
          </button>
        ) : (
          <span className="text-[11.5px] text-attention" title={source.error ?? undefined}>
            {t(`databases.status.${source.status as Exclude<typeof source.status, 'ready'>}`)}
          </span>
        )}
      </div>
      {container && asksLogin && <LoginForm projectId={project.id} container={container} user={source.user} />}
      {ready && open && <Browser project={project} source={source} />}
    </li>
  )
}

/** Signs in to a container's database server with a user and password kept in hinoko. */
function LoginForm({ projectId, container, user }: { projectId: string; container: string; user: string | null }) {
  const { t } = useTranslation()
  const errorText = useApiError()
  const login = useDatabaseLogin(projectId)
  const submit = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault()
    const form = new FormData(e.currentTarget)
    login.mutate({ container, user: String(form.get('user')), password: String(form.get('password')) })
  }
  return (
    <form onSubmit={submit} className="flex flex-wrap items-end gap-2 px-5 pb-4">
      <p className="w-full text-[11.5px] text-muted">{t('databases.loginHint')}</p>
      <input name="user" required maxLength={256} defaultValue={user ?? ''} aria-label={t('auth.username')} placeholder={t('auth.username')} autoComplete="off" className={`${FIELD} w-40`} />
      <input name="password" type="password" maxLength={1024} aria-label={t('auth.password')} placeholder={t('auth.password')} autoComplete="new-password" className={`${FIELD} w-40`} />
      <button type="submit" className={BUTTON} disabled={login.isPending}>
        {t('common.save')}
      </button>
      {login.isError && (
        <p role="alert" className="w-full text-panne">
          {errorText(login.error)}
        </p>
      )}
    </form>
  )
}

type View = 'rows' | 'structure' | 'query'

/** One database of a source: its tables, a table's rows and structure, and read-only queries. */
function Browser({ project, source }: { project: ProjectSummary; source: DatabaseSource }) {
  const { t } = useTranslation()
  const format = useFormat()
  const errorText = useApiError()
  const [database, setDatabase] = useState(source.database ?? source.databases[0]?.name ?? null)
  const [table, setTable] = useState<DatabaseTable>()
  const [view, setView] = useState<View>('query')
  const tables = useDatabaseRead(project.id, source.location, database, { kind: 'tables' })
  const list = tables.data?.kind === 'tables' ? tables.data : undefined

  const pick = (next: DatabaseTable) => {
    setTable(next)
    if (view === 'query') setView('rows')
  }
  const chip = (to: View, label: string) => (
    <button type="button" className={CHIP} aria-pressed={view === to} disabled={to !== 'query' && !table} onClick={() => setView(to)}>
      {label}
    </button>
  )

  return (
    <div className="flex flex-col gap-3 border-t border-line px-5 py-4 md:flex-row">
      <div className="flex shrink-0 flex-col gap-2 md:w-56">
        {source.databases.length > 1 && (
          <Dropdown
            value={database ?? ''}
            label={t('databases.database')}
            options={source.databases.map((d) => ({ value: d.name, label: d.name }))}
            onChange={(name) => {
              setDatabase(name)
              setTable(undefined)
              setView('query')
            }}
          />
        )}
        <h3 className="text-[11px] text-muted uppercase">{t('databases.tables')}</h3>
        {tables.error ? (
          <p role="alert" className="text-panne">
            {errorText(tables.error)}
          </p>
        ) : !list ? (
          <p className="text-muted">{t('common.loading')}</p>
        ) : list.tables.length === 0 ? (
          <p className="text-muted">{t('databases.noTables')}</p>
        ) : (
          <ul className="flex max-h-[420px] flex-col overflow-y-auto">
            {list.tables.map((tb) => (
              <li key={`${tb.schema}.${tb.name}`}>
                <button
                  type="button"
                  aria-pressed={tb === table}
                  className="flex w-full items-center gap-2 rounded px-2 py-[3px] text-left hover:bg-[#23252c] aria-pressed:text-braise"
                  onClick={() => pick(tb)}
                >
                  <span className="min-w-0 flex-1 truncate font-mono text-[11.5px]">{tb.schema && tb.schema !== 'public' ? `${tb.schema}.${tb.name}` : tb.name}</span>
                  <span className="shrink-0 text-[10.5px] text-muted">{tb.view ? t('databases.view') : tb.rows !== null && `~${format.compact(tb.rows)}`}</span>
                </button>
              </li>
            ))}
          </ul>
        )}
      </div>
      <div className="flex min-w-0 flex-1 flex-col gap-3">
        <div className="flex flex-wrap gap-2">
          {chip('rows', t('databases.rows'))}
          {chip('structure', t('databases.structure'))}
          {chip('query', t('databases.query'))}
        </div>
        {view === 'query' || !table ? (
          <Query project={project} source={source} database={database} />
        ) : view === 'rows' ? (
          <Rows key={`${database}.${table.schema}.${table.name}`} project={project} source={source} database={database} table={table} />
        ) : (
          <Structure project={project} source={source} database={database} table={table} />
        )}
      </div>
    </div>
  )
}

interface ReadProps {
  project: ProjectSummary
  source: DatabaseSource
  database: string | null
}

/** A page of a table's rows, sorted by a column. */
function Rows({ project, source, database, table }: ReadProps & { table: DatabaseTable }) {
  const { t } = useTranslation()
  const errorText = useApiError()
  const [sort, setSort] = useState<{ column: string; descending: boolean }>()
  const [offset, setOffset] = useState(0)
  const ask: DatabaseAsk = { kind: 'rows', schema: table.schema, table: table.name, sort: sort?.column ?? null, descending: !!sort?.descending, offset }
  const { data, error } = useDatabaseRead(project.id, source.location, database, ask)
  if (error)
    return (
      <p role="alert" className="text-panne">
        {errorText(error)}
      </p>
    )
  if (data?.kind !== 'rows') return <p className="text-muted">{t('common.loading')}</p>
  const { result } = data
  const sortBy = (column: string) => {
    setSort({ column, descending: sort?.column === column && !sort.descending })
    setOffset(0)
  }
  return (
    <>
      <Result result={result} sort={sort} onSort={sortBy} paged />
      <div className="flex items-center gap-2 text-[11.5px] text-muted">
        <button type="button" className={ICON_BUTTON} aria-label={t('databases.previous')} disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE))}>
          <ChevronLeft className="size-[14px]" />
        </button>
        <button type="button" className={ICON_BUTTON} aria-label={t('databases.next')} disabled={result.cut !== 'rows'} onClick={() => setOffset(offset + PAGE)}>
          <ChevronRight className="size-[14px]" />
        </button>
        {result.rows.length > 0 && t('databases.range', { from: offset + 1, to: offset + result.rows.length })}
      </div>
    </>
  )
}

/** A table's columns and indexes. */
function Structure({ project, source, database, table }: ReadProps & { table: DatabaseTable }) {
  const { t } = useTranslation()
  const errorText = useApiError()
  const { data, error } = useDatabaseRead(project.id, source.location, database, { kind: 'table', schema: table.schema, table: table.name })
  if (error)
    return (
      <p role="alert" className="text-panne">
        {errorText(error)}
      </p>
    )
  if (data?.kind !== 'table') return <p className="text-muted">{t('common.loading')}</p>
  const columns: QueryResult = {
    columns: [t('common.name'), t('common.type'), t('databases.default'), t('databases.key')],
    rows: data.columns.map((c) => [
      c.name,
      `${c.data_type}${c.nullable ? '' : ' NOT NULL'}`,
      c.default ?? '',
      [c.primary_key && 'PRIMARY KEY', c.references && `→ ${c.references}`].filter(Boolean).join(' '),
    ]),
    cut: null,
    cells_cut: false,
    elapsed_ms: 0,
  }
  const indexes: QueryResult = {
    columns: [t('common.name'), t('databases.indexColumns')],
    rows: data.indexes.map((i) => [i.name, `${i.columns}${i.primary ? ' · PRIMARY KEY' : i.unique ? ' · UNIQUE' : ''}`]),
    cut: null,
    cells_cut: false,
    elapsed_ms: 0,
  }
  return (
    <>
      <Result result={columns} />
      <h3 className="text-[11px] text-muted uppercase">{t('databases.indexes')}</h3>
      <Result result={indexes} />
    </>
  )
}

/** A read-only SQL editor and what its query returned. */
function Query({ project, source, database }: ReadProps) {
  const { t } = useTranslation()
  const format = useFormat()
  const errorText = useApiError()
  const [sql, setSql] = useState('')
  const run = useDatabaseQuery(project.id, source.location, database)
  const submit = (e?: FormEvent) => {
    e?.preventDefault()
    if (sql.trim() && !run.isPending) run.mutate(sql)
  }
  const detail = run.error instanceof HttpError ? run.error.detail : undefined
  return (
    <>
      <form onSubmit={submit} className="flex flex-col gap-2">
        <textarea
          value={sql}
          onChange={(e) => setSql(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) submit(e)
          }}
          aria-label={t('databases.query')}
          spellCheck={false}
          rows={4}
          maxLength={65536}
          className={`${FIELD} resize-y font-mono text-[12px]`}
        />
        <div className="flex flex-wrap items-center gap-3">
          <button type="submit" className={BUTTON} disabled={!sql.trim() || run.isPending}>
            {t('databases.run')}
          </button>
          <span className="text-[11.5px] text-muted">{t('databases.readOnly')}</span>
        </div>
      </form>
      {run.isError && (
        <div role="alert" className="flex flex-col gap-2 text-panne">
          <p>{errorText(run.error)}</p>
          {detail && <pre className={`${CODE} whitespace-pre-wrap`}>{detail}</pre>}
        </div>
      )}
      {run.data?.kind === 'rows' && (
        <>
          <Result result={run.data.result} />
          <p className="text-[11px] text-muted">{format.ms(run.data.result.elapsed_ms)}</p>
        </>
      )}
    </>
  )
}

/** Rows as a table, `NULL` apart from empty text; headers sort when `onSort` is given. */
function Result({
  result,
  sort,
  onSort,
  paged,
}: {
  result: QueryResult
  sort?: { column: string; descending: boolean }
  onSort?: (column: string) => void
  /** The rows are a page: more rows than shown is no cut. */
  paged?: boolean
}) {
  const { t } = useTranslation()
  const Arrow = sort?.descending ? ArrowDown : ArrowUp
  return (
    <>
      {result.rows.length === 0 ? (
        <p className="text-muted">{t('databases.noRows')}</p>
      ) : (
        <div className="max-h-[480px] overflow-auto rounded-md border border-line">
          <table className="w-full text-left font-mono text-[11.5px]">
            <thead className="sticky top-0 bg-panel text-muted">
              <tr>
                {result.columns.map((c, i) => (
                  <th key={i} className="px-2 py-1 font-normal whitespace-nowrap" aria-sort={sort?.column === c ? (sort.descending ? 'descending' : 'ascending') : undefined}>
                    {onSort ? (
                      <button type="button" className="flex items-center gap-1 hover:text-fg" onClick={() => onSort(c)}>
                        {c}
                        {sort?.column === c && <Arrow className="size-[11px]" />}
                      </button>
                    ) : (
                      c
                    )}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {result.rows.map((row, r) => (
                <tr key={r} className="border-t border-line">
                  {row.map((cell, i) => (
                    <td key={i} className="max-w-[320px] truncate px-2 py-[3px]" title={cell ?? undefined}>
                      {cell === null ? <span className="text-muted italic">NULL</span> : cell}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {((result.cut && !(paged && result.cut === 'rows')) || result.cells_cut) && (
        <p className="text-[11.5px] text-attention">
          {[result.cut === 'rows' && !paged && t('databases.cutRows', { limit: result.rows.length }), result.cut === 'bytes' && t('databases.cutBytes'), result.cells_cut && t('databases.cellsCut')]
            .filter(Boolean)
            .join(' ')}
        </p>
      )}
    </>
  )
}
