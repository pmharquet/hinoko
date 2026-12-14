import { type FormEvent, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useStartTwoFactorSetup, useTwoFactorStatus } from '../api/twofactor'
import type { TwoFactorSetup } from '../api/types'
import { Field, Outcome, Section } from '../components/FormParts'
import { useFormat } from '../lib/format'
import { BUTTON, FIELD, SECONDARY } from '../lib/styles'
import { useErrorText } from '../lib/useErrorText'
import { ActionDialog } from './ActionDialog'
import { RecoveryCodesPanel } from './RecoveryCodesPanel'
import { SetupPanel } from './SetupPanel'
import { useCodeError } from './useCodeError'

type View = { kind: 'idle' } | { kind: 'password' } | { kind: 'setup'; setup: TwoFactorSetup } | { kind: 'codes'; codes: string[] }

/** What the profile page shows of two-factor authentication: set it up, turn it off, new recovery codes. */
export function TwoFactorSection() {
  const { t } = useTranslation()
  const format = useFormat()
  const errorText = useErrorText()
  const { data: status, error } = useTwoFactorStatus()
  const [view, setView] = useState<View>({ kind: 'idle' })
  const [action, setAction] = useState<'disable' | 'regenerate' | null>(null)

  return (
    <Section title={t('twoFactor.title')} hint={t('twoFactor.hint')}>
      {!status ? (
        <p className="text-muted">{error ? errorText(error) : t('common.loading')}</p>
      ) : view.kind === 'password' ? (
        <PasswordStep onStarted={(setup) => setView({ kind: 'setup', setup })} onCancel={() => setView({ kind: 'idle' })} />
      ) : view.kind === 'setup' ? (
        <SetupPanel
          base="/api/me/2fa"
          setup={view.setup}
          onEnabled={(codes) => setView({ kind: 'codes', codes })}
          onCancel={() => setView({ kind: 'idle' })}
        />
      ) : view.kind === 'codes' ? (
        <RecoveryCodesPanel codes={view.codes} onDone={() => setView({ kind: 'idle' })} />
      ) : status.enabled ? (
        <>
          <p>
            {status.enabled_at && t('twoFactor.on', { date: format.date(status.enabled_at) })}
            <span className={`ml-2 text-[12px] ${status.recovery_codes_left <= 2 ? 'text-attention' : 'text-muted'}`}>
              {t('twoFactor.recoveryLeft', { count: status.recovery_codes_left })}
            </span>
          </p>
          {status.required && (
            <p role="note" className="max-w-[64ch] text-[12px] text-muted">
              {t('twoFactor.requiredNote')}
            </p>
          )}
          <div className="flex flex-wrap gap-2">
            <button type="button" className={SECONDARY} onClick={() => setAction('regenerate')}>
              {t('twoFactor.newCodes')}
            </button>
            {!status.required && (
              <button type="button" className={SECONDARY} onClick={() => setAction('disable')}>
                {t('twoFactor.turnOff')}
              </button>
            )}
          </div>
        </>
      ) : (
        <>
          <p className="text-muted">{t('twoFactor.off')}</p>
          <button type="button" className={BUTTON} onClick={() => setView({ kind: 'password' })}>
            {t('twoFactor.start')}
          </button>
        </>
      )}
      {action && <ActionDialog action={action} onClose={() => setAction(null)} />}
    </Section>
  )
}

/** The password comes first: a stolen session alone can't add its own authenticator. */
function PasswordStep({ onStarted, onCancel }: { onStarted: (setup: TwoFactorSetup) => void; onCancel: () => void }) {
  const { t } = useTranslation()
  const codeError = useCodeError()
  const start = useStartTwoFactorSetup()
  const [password, setPassword] = useState('')

  const submit = (e: FormEvent) => {
    e.preventDefault()
    if (password) start.mutate({ password }, { onSuccess: onStarted })
  }

  return (
    <form onSubmit={submit} className="flex flex-col gap-3">
      <p className="text-[12px] text-muted">{t('twoFactor.setup.passwordHint')}</p>
      <Field label={t('auth.password')}>
        <input
          className={FIELD}
          type="password"
          value={password}
          onChange={(e) => {
            setPassword(e.target.value)
            start.reset()
          }}
          autoComplete="current-password"
          autoFocus
          required
        />
      </Field>
      <Outcome error={codeError(start.error)} />
      <div className="flex gap-2">
        <button type="submit" disabled={!password || start.isPending} className={BUTTON}>
          {t('twoFactor.setup.continue')}
        </button>
        <button type="button" className={`${SECONDARY} self-start`} onClick={onCancel}>
          {t('common.cancel')}
        </button>
      </div>
    </form>
  )
}
