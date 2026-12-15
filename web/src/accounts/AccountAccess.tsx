import { type FormEvent, useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useServers } from '../api/hub'
import { useProjects } from '../api/projects'
import { useSetMemberAccess } from '../api/settings'
import type { AccountRole, Member, MemberAccess } from '../api/types'
import { Dialog } from '../components/Dialog'
import { Outcome } from '../components/FormParts'
import { useFormat } from '../lib/format'
import { CONFIRM, SECONDARY } from '../lib/styles'
import { useErrorText } from '../lib/useErrorText'

/** Beside an account's name in the settings: its role. */
export function RoleChip({ member }: { member: Member }) {
  const { t } = useTranslation()
  return member.role === 'admin' ? (
    <span className="rounded-md bg-braise/12 px-2 py-[2px] text-[11px] font-medium text-braise">{t('settings.members.roles.admin')}</span>
  ) : (
    <span className="rounded-md bg-line px-2 py-[2px] text-[11px] font-medium text-muted">{t('settings.members.roles.member')}</span>
  )
}

/** Under a member's name: the projects it signs in to. */
export function MemberProjects({ member }: { member: Member }) {
  const { t } = useTranslation()
  const format = useFormat()
  const { data: projects } = useProjects()
  if (member.role !== 'member') return null
  if (member.projects.length === 0) return <p className="mt-[2px] text-[11px] text-attention">{t('settings.members.noProjects')}</p>
  if (!projects) return null
  const names = member.projects.flatMap((id) => projects.find((p) => p.id === id)?.name ?? [])
  return <p className="mt-[2px] text-[11px] text-muted">{t('settings.members.projects', { projects: format.list(names) })}</p>
}

/**
 * The role of an account and, for a member, the projects whose sign-in it
 * passes: in the dialogs that add an account or change its access.
 */
export function AccessFields({ access, onChange }: { access: MemberAccess; onChange: (access: MemberAccess) => void }) {
  const { t } = useTranslation()
  const id = useId()
  const { data: projects } = useProjects()
  const { data: servers } = useServers()
  const roles: AccountRole[] = ['member', 'admin']
  const toggle = (project: string, on: boolean) =>
    onChange({ ...access, projects: on ? [...access.projects, project] : access.projects.filter((p) => p !== project) })

  return (
    <>
      <fieldset className="flex flex-col gap-2">
        <legend className="mb-1 text-[11px] text-muted">{t('settings.members.role')}</legend>
        {roles.map((role) => (
          <div key={role} className="flex flex-col gap-[2px]">
            <label htmlFor={`${id}-${role}`} className="flex items-center gap-2">
              <input
                id={`${id}-${role}`}
                type="radio"
                name={`${id}-role`}
                className="accent-braise"
                checked={access.role === role}
                aria-describedby={`${id}-${role}-hint`}
                onChange={() => onChange({ ...access, role })}
              />
              {t(`settings.members.roles.${role}`)}
            </label>
            <p id={`${id}-${role}-hint`} className="pl-6 text-[11px] text-muted">
              {t(`settings.members.roleHints.${role}`)}
            </p>
          </div>
        ))}
      </fieldset>
      {access.role === 'member' && (
        <fieldset className="flex flex-col gap-2">
          <legend className="mb-1 text-[11px] text-muted">{t('settings.members.projectsLabel')}</legend>
          {!projects ? (
            <p className="text-[12px] text-muted">{t('common.loading')}</p>
          ) : projects.length === 0 ? (
            <p className="text-[12px] text-muted">{t('projects.empty')}</p>
          ) : (
            <ul className="flex max-h-[220px] flex-col gap-2 overflow-y-auto">
              {projects.map((project) => (
                <li key={project.id}>
                  <label className="flex items-center gap-2">
                    <input
                      type="checkbox"
                      className="accent-braise"
                      checked={access.projects.includes(project.id)}
                      onChange={(e) => toggle(project.id, e.target.checked)}
                    />
                    <span className="min-w-0 truncate">{project.name}</span>
                    <span className="shrink-0 text-[11px] text-muted">{servers?.find((s) => s.id === project.server_id)?.name}</span>
                  </label>
                </li>
              ))}
            </ul>
          )}
        </fieldset>
      )}
    </>
  )
}

/** Opens the dialog that changes another account's role and projects. */
export function AccessButton({ member }: { member: Member }) {
  const { t } = useTranslation()
  const [open, setOpen] = useState(false)
  if (member.current) return null
  return (
    <>
      <button type="button" className={SECONDARY} onClick={() => setOpen(true)}>
        {t('settings.members.access')}
      </button>
      {open && <AccessDialog member={member} onClose={() => setOpen(false)} />}
    </>
  )
}

function AccessDialog({ member, onClose }: { member: Member; onClose: () => void }) {
  const { t } = useTranslation()
  const errorText = useErrorText()
  const save = useSetMemberAccess()
  const [access, setAccess] = useState<MemberAccess>({ role: member.role, projects: member.projects })
  // Taking a right away signs the account out everywhere.
  const shrinks =
    access.role === 'member' && (member.role === 'admin' || member.projects.some((p) => !access.projects.includes(p)))

  const submit = (e: FormEvent) => {
    e.preventDefault()
    save.mutate({ id: member.id, ...access }, { onSuccess: onClose })
  }

  return (
    <Dialog
      title={t('settings.members.accessTitle', { username: member.username })}
      onClose={onClose}
      footer={
        <>
          <button type="button" className={SECONDARY} onClick={onClose}>
            {t('common.cancel')}
          </button>
          <button type="submit" form="member-access" disabled={save.isPending} className={CONFIRM}>
            {t('common.save')}
          </button>
        </>
      }
    >
      <form id="member-access" onSubmit={submit} className="flex flex-col gap-4">
        <AccessFields access={access} onChange={setAccess} />
        {shrinks && (
          <p role="note" className="text-[12px] text-attention">
            {t('settings.members.signsOut', { username: member.username })}
          </p>
        )}
        <Outcome
          error={errorText(save.error, {
            400: t('settings.members.unknownProject'),
            404: t('settings.members.gone'),
            409: t('settings.members.lastAdmin'),
          })}
        />
      </form>
    </Dialog>
  )
}
