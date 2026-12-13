import { ChevronRight, CornerLeftUp, Folder, FolderGit2, LoaderCircle } from 'lucide-react'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import type { DirListing } from '../api/types'
import { useApiError } from '../lib/apiError'
import { FIELD } from '../lib/styles'

/** Browses a server's folders; the folder shown is the one picked. */
export function FileBrowser({
  path,
  onNavigate,
  listing,
  loading,
  error,
}: {
  /** Folder asked for (the listing may still be the previous one). */
  path: string
  onNavigate: (path: string) => void
  listing: DirListing | undefined
  loading: boolean
  error: unknown
}) {
  const { t } = useTranslation()
  const errorText = useApiError()
  const [typed, setTyped] = useState(path)
  const [showHidden, setShowHidden] = useState(false)
  // The field follows navigation (breadcrumb, list) until edited again.
  const [typedFor, setTypedFor] = useState(path)
  if (typedFor !== path) {
    setTypedFor(path)
    setTyped(path)
  }

  // Not a <form>: the browser sits inside the add-project form.
  const go = () => {
    const target = typed.trim()
    if (target) onNavigate(target.startsWith('/') ? target : `/${target}`)
  }
  const entries = listing?.entries.filter((e) => showHidden || !e.name.startsWith('.')) ?? []
  const hiddenCount = (listing?.entries.length ?? 0) - entries.length
  const join = (name: string) => (listing?.path === '/' ? `/${name}` : `${listing?.path}/${name}`)
  const crumbs = (listing?.path ?? path).split('/').filter(Boolean)

  return (
    <div className="flex flex-col gap-2">
      <div className="flex gap-2">
        <input
          className={`${FIELD} min-w-0 flex-1 font-mono text-[11.5px]`}
          value={typed}
          onChange={(e) => setTyped(e.target.value)}
          onKeyDown={(e) => {
            if (e.key !== 'Enter') return
            e.preventDefault()
            go()
          }}
          aria-label={t('files.path')}
          spellCheck={false}
          autoComplete="off"
        />
        <button type="button" onClick={go} className="shrink-0 rounded-md border border-line px-3 text-[12px] transition-colors hover:bg-[#23252c]">
          {t('files.go')}
        </button>
      </div>

      <nav aria-label={t('files.breadcrumb')} className="flex min-w-0 flex-wrap items-center gap-[2px] text-[11.5px] text-muted">
        <button type="button" className="rounded px-1 font-mono hover:text-fg" onClick={() => onNavigate('/')}>
          /
        </button>
        {crumbs.map((part, i) => (
          <span key={i} className="flex min-w-0 items-center gap-[2px]">
            {i > 0 && <ChevronRight aria-hidden="true" className="size-3 shrink-0" />}
            <button
              type="button"
              className={`max-w-[160px] truncate rounded px-1 font-mono hover:text-fg ${i === crumbs.length - 1 ? 'text-fg' : ''}`}
              aria-current={i === crumbs.length - 1 ? 'location' : undefined}
              onClick={() => onNavigate(`/${crumbs.slice(0, i + 1).join('/')}`)}
            >
              {part}
            </button>
          </span>
        ))}
        {loading && <LoaderCircle aria-hidden="true" className="ml-1 size-3 animate-spin" />}
      </nav>

      <div
        role="list"
        aria-label={t('files.label')}
        aria-busy={loading}
        className="h-[260px] overflow-y-auto overscroll-contain rounded-md border border-line bg-bg p-1"
      >
        {listing?.parent && (
          <Row icon={<CornerLeftUp className="size-[14px] text-muted" strokeWidth={1.75} />} onClick={() => onNavigate(listing.parent!)}>
            <span className="text-muted">{t('files.parent')}</span>
          </Row>
        )}
        {error ? (
          <p role="alert" className="px-3 py-3 text-panne">
            {errorText(error)}
          </p>
        ) : (
          listing &&
          entries.length === 0 && <p className="px-3 py-3 text-muted">{t('files.empty')}</p>
        )}
        {!error &&
          entries.map((entry) => (
            <Row
              key={entry.name}
              icon={
                entry.repo ? (
                  <FolderGit2 className="size-[14px] text-braise" strokeWidth={1.75} />
                ) : (
                  <Folder className="size-[14px] text-muted" strokeWidth={1.75} />
                )
              }
              onClick={() => onNavigate(join(entry.name))}
            >
              <span className="min-w-0 flex-1 truncate">{entry.name}</span>
              {entry.repo && <span className="rounded bg-braise/12 px-[6px] py-px text-[10.5px] font-medium text-braise">git</span>}
            </Row>
          ))}
        {listing?.truncated && <p className="px-3 py-2 text-[11px] text-muted">{t('files.truncated')}</p>}
      </div>

      {(hiddenCount > 0 || showHidden) && (
        <label className="flex items-center gap-2 self-start text-[11.5px] text-muted">
          <input type="checkbox" checked={showHidden} onChange={(e) => setShowHidden(e.target.checked)} className="accent-braise" />
          {t('files.showHidden', { count: hiddenCount })}
        </label>
      )}
    </div>
  )
}

function Row({ icon, onClick, children }: { icon: React.ReactNode; onClick: () => void; children: React.ReactNode }) {
  return (
    <div role="listitem">
      <button
        type="button"
        onClick={onClick}
        className="flex w-full items-center gap-[10px] rounded-[6px] px-[10px] py-[7px] text-left transition-colors hover:bg-[#221d27] focus-visible:bg-[#221d27]"
      >
        {icon}
        {children}
      </button>
    </div>
  )
}
