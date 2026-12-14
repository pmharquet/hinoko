import { type FormEvent, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useDisableTwoFactor, useRegenerateRecoveryCodes } from '../api/twofactor'
import { Dialog } from '../components/Dialog'
import { Field, Outcome } from '../components/FormParts'
import { BUTTON, DANGER, FIELD, SECONDARY } from '../lib/styles'
import { RecoveryCodesPanel } from './RecoveryCodesPanel'
import { useCodeError } from './useCodeError'

/** Turning two-factor authentication off, or making new recovery codes: both ask for the password and a current code. */
export function ActionDialog({ action, onClose }: { action: 'disable' | 'regenerate'; onClose: () => void }) {
  const { t } = useTranslation()
  const codeError = useCodeError()
  const disable = useDisableTwoFactor()
  const regenerate = useRegenerateRecoveryCodes()
  const [password, setPassword] = useState('')
  const [code, setCode] = useState('')
  const mutation = action === 'disable' ? disable : regenerate
  const codes = regenerate.data?.codes

  const submit = (e: FormEvent) => {
    e.preventDefault()
    if (password && code.trim()) mutation.mutate({ password, code: code.trim() }, { onSuccess: action === 'disable' ? onClose : undefined })
  }

  if (codes) {
    return (
      <Dialog title={t('twoFactor.newCodes')} onClose={onClose}>
        <RecoveryCodesPanel codes={codes} onDone={onClose} />
      </Dialog>
    )
  }

  return (
    <Dialog
      title={action === 'disable' ? t('twoFactor.disable.title') : t('twoFactor.newCodes')}
      onClose={onClose}
      footer={
        <>
          <button type="button" className={SECONDARY} onClick={onClose}>
            {t('common.cancel')}
          </button>
          <button type="submit" form="two-factor-action" disabled={!password || !code.trim() || mutation.isPending} className={action === 'disable' ? DANGER : BUTTON}>
            {action === 'disable' ? t('twoFactor.turnOff') : t('twoFactor.regenerate.submit')}
          </button>
        </>
      }
    >
      <form id="two-factor-action" onSubmit={submit} className="flex flex-col gap-3">
        <p className="text-[12px] text-muted">{t(`twoFactor.${action}.hint`)}</p>
        <Field label={t('auth.password')}>
          <input className={FIELD} type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" required />
        </Field>
        <Field label={t('twoFactor.code.appOrRecovery')}>
          <input className={FIELD} value={code} onChange={(e) => setCode(e.target.value)} autoComplete="one-time-code" spellCheck={false} required />
        </Field>
        <Outcome error={codeError(mutation.error, { 409: t('twoFactor.requiredNote') })} />
      </form>
    </Dialog>
  )
}
