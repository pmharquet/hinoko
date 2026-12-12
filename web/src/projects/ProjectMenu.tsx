import { useNavigate } from '@tanstack/react-router'
import { Ellipsis, FolderOpen, Pencil, Trash2 } from 'lucide-react'
import { type FormEvent, useId, useState } from 'react'
import { Trans, useTranslation } from 'react-i18next'
import { useRemoveProject, useRenameProject } from '../api/projects'
import type { ProjectSummary } from '../api/types'
import { Dialog } from '../components/Dialog'
import { Menu } from '../components/Dropdown'
import { useApiError } from '../lib/apiError'
import { BUTTON, DANGER, FIELD, SECONDARY } from '../lib/styles'

/** The "…" menu of a project: open it, rename it, or stop tracking it. */
export function ProjectMenu({
  project,
  open = true,
  onRemoved,
  className = '',
}: {
  project: ProjectSummary
  /** Offer to open the project (not on its own page). */
  open?: boolean
  /** Called once removed; the menu may be gone by then. */
  onRemoved?: () => void
  className?: string
}) {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const [action, setAction] = useState<'rename' | 'remove' | null>(null)
  const items = [
    ...(open
      ? [
          {
            id: 'open',
            label: t('projects.open'),
            icon: <FolderOpen className="size-[14px]" strokeWidth={1.75} />,
            onSelect: () => void navigate({ to: '/projets/$projectId', params: { projectId: project.id } }),
          },
        ]
      : []),
    {
      id: 'rename',
      label: t('projects.rename'),
      icon: <Pencil className="size-[14px]" strokeWidth={1.75} />,
      onSelect: () => setAction('rename'),
    },
    // hinoko's own project stays: it is how the platform keeps itself up to date.
    ...(project.builtin
      ? []
      : [
          {
            id: 'remove',
            label: t('projects.remove'),
            icon: <Trash2 className="size-[14px]" strokeWidth={1.75} />,
            onSelect: () => setAction('remove'),
          },
        ]),
  ]
  return (
    <>
      <Menu label={t('projects.menu', { name: project.name })} items={items} className={`size-7 text-muted hover:text-fg ${className}`}>
        <Ellipsis className="size-[15px]" />
      </Menu>
      {action === 'rename' && <RenameDialog project={project} onClose={() => setAction(null)} />}
      {action === 'remove' && <RemoveDialog project={project} onClose={() => setAction(null)} onRemoved={onRemoved} />}
    </>
  )
}

function RenameDialog({ project, onClose }: { project: ProjectSummary; onClose: () => void }) {
  const { t } = useTranslation()
  const errorText = useApiError()
  const fieldId = useId()
  const [name, setName] = useState(project.name)
  const rename = useRenameProject(project.id)
  const changed = name.trim() && name.trim() !== project.name

  const submit = (e: FormEvent) => {
    e.preventDefault()
    if (changed) rename.mutate({ name: name.trim() }, { onSuccess: onClose })
  }

  return (
    <Dialog title={t('projects.renameTitle')} onClose={onClose} className="max-w-[460px]">
      <form onSubmit={submit} className="flex flex-col gap-3">
        <label htmlFor={fieldId} className="text-[12px] text-muted">
          {t('addProject.name')}
        </label>
        <input
          id={fieldId}
          className={FIELD}
          value={name}
          maxLength={100}
          autoComplete="off"
          spellCheck={false}
          onChange={(e) => {
            setName(e.target.value)
            rename.reset()
          }}
        />
        <p className="text-[11.5px] text-muted">{t('projects.renameHint', { path: project.path })}</p>
        {rename.isError && (
          <p role="alert" className="text-panne">
            {errorText(rename.error)}
          </p>
        )}
        <button type="submit" className={`${BUTTON} mt-1`} disabled={!changed || rename.isPending}>
          {t('common.save')}
        </button>
      </form>
    </Dialog>
  )
}

function RemoveDialog({ project, onClose, onRemoved }: { project: ProjectSummary; onClose: () => void; onRemoved?: () => void }) {
  const { t } = useTranslation()
  const remove = useRemoveProject()
  const errorText = useApiError()
  return (
    <Dialog
      title={t('projects.removeTitle')}
      onClose={onClose}
      className="max-w-[440px]"
      footer={
        <>
          <button type="button" className={SECONDARY} onClick={onClose}>
            {t('common.cancel')}
          </button>
          <button
            type="button"
            disabled={remove.isPending}
            className={DANGER}
            // Not `mutate`'s own callbacks: removing the project from the cache
            // unmounts this dialog before they would run.
            onClick={() =>
              remove.mutateAsync(project.id).then(
                () => {
                  onClose()
                  onRemoved?.()
                },
                () => {},
              )
            }
          >
            {t('projects.removeConfirm')}
          </button>
        </>
      }
    >
      <p>
        <Trans i18nKey="projects.removeBody" values={{ name: project.name }} components={{ b: <span className="font-medium" /> }} />
      </p>
      <p className="mt-2 text-muted">{t('projects.removeHint', { path: project.path })}</p>
      {remove.isError && <p role="alert" className="mt-3 text-panne">{errorText(remove.error)}</p>}
    </Dialog>
  )
}
