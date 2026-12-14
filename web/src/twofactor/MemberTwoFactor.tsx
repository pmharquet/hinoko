import { type FormEvent, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useResetTwoFactor } from '../api/twofactor'
import type { Member } from '../api/types'
import { Dialog } from '../components/Dialog'
import { DocsLink } from '../components/DocsLink'
import { Field, Outcome } from '../components/FormParts'
import { DANGER, FIELD, SECONDARY } from '../lib/styles'
import { useCodeError } from './useCodeError'

/** Beside a member's name in the settings: it has two-factor authentication on. */
export function TwoFactorChip({ member }: { member: Member }) {
  const { t } = useTranslation()
  if (!member.two_factor) return null
  return <span className="rounded-md bg-ok/12 px-2 py-[2px] text-[11px] font-medium text-ok">{t('twoFactor.members.on')}</span>
}

/** Lets another account remove a member's two-factor authentication, for one who lost the authenticator and recovery codes. */
export function ResetTwoFactorButton({ member }: { member: Member }) {
  const { t } = useTranslation()
  const [open, setOpen] = useState(false)
  if (member.current || !member.two_factor) return null
  return (
    <>
      <button type="button" className={SECONDARY} onClick={() => setOpen(true)}>
        {t('twoFactor.members.reset')}
      </button>
      {open && <ResetDialog member={member} onClose={() => setOpen(false)} />}
    </>
  )
}

function ResetDialog({ member, onClose }: { member: Member; onClose: () => void }) {
  const { t } = useTranslation()
  const codeError = useCodeError()
  const reset = useResetTwoFactor()
  const [password, setPassword] = useState('')

  const submit = (e: FormEvent) => {
    e.preventDefault()
    if (password) reset.mutate({ id: member.id, password }, { onSuccess: onClose })
  }

  return (
    <Dialog
      title={t('twoFactor.members.resetTitle', { username: member.username })}
      onClose={onClose}
      footer={
        <>
          <button type="button" className={SECONDARY} onClick={onClose}>
            {t('common.cancel')}
          </button>
          <button type="submit" form="reset-two-factor" disabled={!password || reset.isPending} className={DANGER}>
            {t('twoFactor.members.resetSubmit')}
          </button>
        </>
      }
    >
      <form id="reset-two-factor" onSubmit={submit} className="flex flex-col gap-3">
        <p className="text-[12px] text-muted">
          {t('twoFactor.members.resetHint', { username: member.username })} <DocsLink section="twoFactor" />
        </p>
        <Field label={t('settings.members.yourPassword')}>
          <input className={FIELD} type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" required />
        </Field>
        <Outcome error={codeError(reset.error, { 404: t('settings.members.gone') })} />
      </form>
    </Dialog>
  )
}
