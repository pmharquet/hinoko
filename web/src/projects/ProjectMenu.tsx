import { useNavigate } from '@tanstack/react-router'
import { Ellipsis, FolderOpen, Trash2 } from 'lucide-react'
import { useState } from 'react'
import { Trans, useTranslation } from 'react-i18next'
import { useRemoveProject } from '../api/projects'
import type { ProjectSummary } from '../api/types'
import { Dialog } from '../components/Dialog'
import { Menu } from '../components/Dropdown'
import { useApiError } from '../lib/apiError'
import { SECONDARY } from '../lib/styles'

/** The "…" menu of a project: open it, or stop tracking it. */
export function ProjectMenu({ project, open = true, className = '' }: { project: ProjectSummary; open?: boolean; className?: string }) {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const [confirming, setConfirming] = useState(false)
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
      id: 'remove',
      label: t('projects.remove'),
      icon: <Trash2 className="size-[14px]" strokeWidth={1.75} />,
      onSelect: () => setConfirming(true),
    },
  ]
  return (
    <>
      <Menu label={t('projects.menu', { name: project.name })} items={items} className={`grid size-7 place-items-center text-muted hover:text-fg ${className}`}>
        <Ellipsis className="size-[15px]" />
      </Menu>
      {confirming && <RemoveDialog project={project} onClose={() => setConfirming(false)} />}
    </>
  )
}

function RemoveDialog({ project, onClose }: { project: ProjectSummary; onClose: () => void }) {
  const { t } = useTranslation()
  const navigate = useNavigate()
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
            className="rounded-md bg-panne px-3 py-[6px] text-[12px] font-medium text-bg disabled:opacity-50"
            onClick={() =>
              remove.mutate(project.id, {
                onSuccess: () => {
                  onClose()
                  void navigate({ to: '/projets' })
                },
              })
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
