import { type FormEvent, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { type TwoFactorBase, useEnableTwoFactor, useTwoFactorSetup } from '../api/twofactor'
import { CodeBlock } from '../components/CodeBlock'
import { Field, Outcome } from '../components/FormParts'
import { BUTTON, FIELD, SECONDARY } from '../lib/styles'
import { useCodeError } from './useCodeError'

/**
 * Sets up the authenticator app: the QR code and secret, then a first code to
 * turn two-factor authentication on. `onEnabled` gets the recovery codes.
 */
export function SetupPanel({ base, onEnabled, onCancel }: { base: TwoFactorBase; onEnabled: (codes: string[]) => void; onCancel?: () => void }) {
  const { t } = useTranslation()
  const codeError = useCodeError()
  const { data: setup, error: setupError } = useTwoFactorSetup(base)
  const enable = useEnableTwoFactor(base)
  const [code, setCode] = useState('')

  const submit = (e: FormEvent) => {
    e.preventDefault()
    if (code.trim()) enable.mutate({ code: code.trim() }, { onSuccess: (result) => onEnabled(result.codes) })
  }

  if (!setup) return <p className="text-muted">{setupError ? codeError(setupError) : t('common.loading')}</p>

  return (
    <form onSubmit={submit} className="flex flex-col gap-3">
      <p className="text-[12px] text-muted">{t('twoFactor.setup.scan')}</p>
      <img
        alt={t('twoFactor.setup.qrAlt')}
        src={`data:image/svg+xml;utf8,${encodeURIComponent(setup.qr_svg)}`}
        className="size-[184px] self-start rounded-md bg-white"
      />
      <p className="text-[12px] text-muted">{t('twoFactor.setup.secretHint')}</p>
      <CodeBlock code={setup.secret} label={t('twoFactor.setup.secretLabel')} />
      <Field label={t('twoFactor.setup.confirm')}>
        <input
          className={FIELD}
          value={code}
          onChange={(e) => {
            setCode(e.target.value)
            enable.reset()
          }}
          inputMode="numeric"
          autoComplete="one-time-code"
          maxLength={7}
          spellCheck={false}
          required
        />
      </Field>
      <Outcome error={codeError(enable.error)} />
      <div className="flex gap-2">
        <button type="submit" disabled={!code.trim() || enable.isPending} className={BUTTON}>
          {t('twoFactor.setup.submit')}
        </button>
        {onCancel && (
          <button type="button" className={`${SECONDARY} self-start`} onClick={onCancel}>
            {t('common.cancel')}
          </button>
        )}
      </div>
    </form>
  )
}
