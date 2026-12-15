import { useNavigate } from '@tanstack/react-router'
import { FolderOpen, GitBranchPlus } from 'lucide-react'
import { type FormEvent, type ReactNode, useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useServers } from '../api/hub'
import { useAddProject, useCloneProject, useDirectory } from '../api/projects'
import { useAbout } from '../api/settings'
import { Dialog } from '../components/Dialog'
import { DocsLink } from '../components/DocsLink'
import { Dropdown } from '../components/Dropdown'
import { PixelFlame } from '../components/PixelFlame'
import { useApiError } from '../lib/apiError'
import { BUTTON, FIELD, SECONDARY } from '../lib/styles'
import { TONE_HEX } from '../lib/tones'
import { isOlder } from '../lib/versions'
import { FileBrowser } from './FileBrowser'

type Mode = 'existing' | 'clone'

/** The first release whose agents add folders without git (`AgentHello::folders`). */
const FOLDERS_SINCE = '0.3.0'

const basename = (path: string) => path.split('/').filter(Boolean).at(-1) ?? ''

/** "https://host/user/my-app.git" → "my-app" */
const repoName = (url: string) =>
  basename(url.trim().replace(/[?#].*$/, '').replace(/\.git\/?$/, '').replace(/^[^@/]+@[^:]+:/, '/'))

/**
 * Adds a project: a folder already on a server, picked in its files (a git
 * repository or not), or a repository cloned into a folder of the server.
 */
export function AddProjectDialog({ serverId: initialServer, onClose }: { serverId?: string; onClose: () => void }) {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const errorText = useApiError()
  const formId = useId()
  const { data: servers = [] } = useServers()
  const { data: about } = useAbout()
  const online = servers.filter((s) => s.online)
  const [mode, setMode] = useState<Mode>('existing')
  const [serverId, setServerId] = useState(() => online.find((s) => s.id === initialServer)?.id ?? online[0]?.id)
  const [path, setPath] = useState('/')
  const [url, setUrl] = useState('')
  // `null` until edited: the name follows the folder or the URL.
  const [name, setName] = useState<string | null>(null)
  const directory = useDirectory(serverId, path)
  // The folder picked: only once its own listing is in (not the previous folder's, kept on screen meanwhile).
  const listing = directory.isPlaceholderData ? undefined : directory.data
  const add = useAddProject()
  const clone = useCloneProject()
  const saving = add.isPending || clone.isPending
  const saveError = mode === 'existing' ? add.error : clone.error

  const server = online.find((s) => s.id === serverId)
  // Its agent predates folders without git. Development builds of the hub and agents still carry the
  // previous release's version: an agent as recent as its hub is taken to know them.
  const tooOld =
    !!server && !!about && isOlder(server.agent_version, FOLDERS_SINCE) && isOlder(server.agent_version, about.hub_version)
  const root = listing?.path === '/'
  // A git repository anywhere; another folder too, but not the whole server: backing up, restoring or deploying `/` would touch everything.
  const addable = !!listing && (listing.repo || (!root && !tooOld))
  const folderHint: { tone: string; text: ReactNode } | undefined =
    listing &&
    (listing.repo
      ? { tone: 'text-ok', text: t('addProject.isRepo', { path: listing.path }) }
      : root
        ? { tone: 'text-muted', text: t('addProject.rootFolder') }
        : tooOld
          ? {
              tone: 'text-attention',
              text: (
                <>
                  {t('addProject.agentTooOld', { server: server.name, version: FOLDERS_SINCE })} <DocsLink section="update" />
                </>
              ),
            }
          : {
              tone: 'text-muted',
              text: (
                <>
                  {t('addProject.plainFolder')} <DocsLink section="foldersWithoutGit" />
                </>
              ),
            })

  const suggested = mode === 'existing' ? (listing ? basename(listing.path) : '') : repoName(url)
  const shownName = name ?? suggested
  const target = listing && shownName.trim() ? (listing.path === '/' ? `/${shownName.trim()}` : `${listing.path}/${shownName.trim()}`) : ''
  const ready =
    !!serverId && !!listing && !directory.isFetching && !!shownName.trim() && (mode === 'existing' ? addable : !!url.trim())

  const switchMode = (next: Mode) => {
    setMode(next)
    setName(null)
    add.reset()
    clone.reset()
  }

  const submit = (e: FormEvent) => {
    e.preventDefault()
    if (!ready || !serverId || !listing) return
    const done = {
      onSuccess: (project: { id: string }) => {
        onClose()
        void navigate({ to: '/projets/$projectId', params: { projectId: project.id } })
      },
    }
    if (mode === 'existing') add.mutate({ server_id: serverId, path: listing.path, name: shownName.trim() }, done)
    else clone.mutate({ server_id: serverId, url: url.trim(), parent: listing.path, name: shownName.trim() }, done)
  }

  return (
    <Dialog
      title={t('projects.add')}
      onClose={onClose}
      className="max-w-[620px]"
      footer={
        online.length > 0 && (
          <>
            {saveError && (
              <p role="alert" className="mr-auto min-w-0 flex-1 text-panne">
                {errorText(saveError)}
                {saveError.message === 'unsafe_repository' && (
                  <>
                    {' '}
                    <DocsLink section="projectNotFound" />
                  </>
                )}
              </p>
            )}
            <button type="button" className={SECONDARY} onClick={onClose}>
              {t('common.cancel')}
            </button>
            <button type="submit" form={formId} disabled={!ready || saving} className={`${BUTTON} !self-auto py-[6px] text-[12px]`}>
              {mode === 'existing' ? t('common.add') : t('addProject.submitClone')}
            </button>
          </>
        )
      }
    >
      {online.length === 0 ? (
        <div className="flex items-center gap-3 py-2 text-muted">
          <PixelFlame color={TONE_HEX.panne} />
          <p>{t('addProject.noServer')}</p>
        </div>
      ) : (
        <form id={formId} onSubmit={submit} className="flex flex-col gap-4">
          <div role="group" aria-label={t('addProject.mode')} className="grid grid-cols-2 gap-1 rounded-lg border border-line bg-bg p-1">
            {(['existing', 'clone'] as const).map((m) => (
              <button
                key={m}
                type="button"
                aria-pressed={mode === m}
                onClick={() => switchMode(m)}
                className={`flex min-w-0 items-center justify-center gap-2 rounded-md px-3 py-[7px] transition-colors ${mode === m ? 'bg-[#221d27] font-medium text-fg' : 'text-muted hover:text-fg'}`}
              >
                {m === 'existing' ? <FolderOpen className="size-[14px] shrink-0" strokeWidth={1.75} /> : <GitBranchPlus className="size-[14px] shrink-0" strokeWidth={1.75} />}
                <span className="truncate">{t(`addProject.${m}`)}</span>
              </button>
            ))}
          </div>
          <p className="-mt-1 text-[11.5px] text-muted">{t(mode === 'existing' ? 'addProject.existingHint' : 'addProject.cloneHint')}</p>

          <Field label={t('common.server')} as="div">
            <Dropdown
              label={t('common.server')}
              value={serverId ?? ''}
              onChange={(id) => {
                setServerId(id)
                setPath('/')
                setName(null)
              }}
              options={online.map((s) => ({ value: s.id, label: s.name, icon: <PixelFlame color={TONE_HEX.ok} /> }))}
              className={`${FIELD} w-full justify-between`}
              iconInTrigger={false}
            />
          </Field>

          {mode === 'clone' && (
            <Field label={t('addProject.url')}>
              <input
                className={`${FIELD} font-mono text-[11.5px]`}
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                placeholder="https://github.com/user/repo.git"
                spellCheck={false}
                autoComplete="off"
                inputMode="url"
              />
            </Field>
          )}

          <Field label={mode === 'existing' ? t('common.folder') : t('addProject.location')} as="div">
            <FileBrowser
              path={path}
              onNavigate={(p) => {
                setPath(p)
                if (mode === 'existing') setName(null)
              }}
              listing={directory.data}
              loading={directory.isFetching}
              error={directory.error}
            />
            {mode === 'existing' && folderHint && !directory.isFetching && <p className={`text-[11.5px] ${folderHint.tone}`}>{folderHint.text}</p>}
          </Field>

          <Field label={mode === 'existing' ? t('common.name') : t('addProject.folder')}>
            <input className={FIELD} value={shownName} onChange={(e) => setName(e.target.value)} maxLength={100} autoComplete="off" spellCheck={false} />
            {mode === 'clone' && target && <p className="font-mono text-[11px] break-all text-muted">{t('addProject.cloneInto', { path: target })}</p>}
          </Field>
        </form>
      )}
    </Dialog>
  )
}

function Field({ label, children, as = 'label' }: { label: string; children: React.ReactNode; as?: 'label' | 'div' }) {
  const Tag = as
  return (
    <Tag className="flex flex-col gap-1">
      <span className="text-[11px] text-muted">{label}</span>
      {children}
    </Tag>
  )
}
