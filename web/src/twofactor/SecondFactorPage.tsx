import { type FormEvent, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { HttpError, useCompleteSignIn, useVerifySecondFactor } from '../api/auth'
import { useSignInTwoFactorSetup } from '../api/twofactor'
import type { SignInChallenge } from '../api/types'
import { Outcome } from '../components/FormParts'
import { LanguageSelect } from '../components/LanguageSelect'
import { PixelFlame } from '../components/PixelFlame'
import { BUTTON, FIELD, SECONDARY } from '../lib/styles'
import { TONE_HEX } from '../lib/tones'
import { RecoveryCodesPanel } from './RecoveryCodesPanel'
import { SetupPanel } from './SetupPanel'
import { useCodeError } from './useCodeError'

/**
 * Second step of a sign-in whose password was right: the code of the
 * authenticator app (or a recovery code), or, when the workspace requires
 * two-factor authentication and the account has none, its setup.
 */
export function SecondFactorPage({ challenge, onBack }: { challenge: SignInChallenge; onBack: () => void }) {
  const { t } = useTranslation()
  return (
    <main className="flex min-h-screen flex-col items-center justify-center gap-4 px-4 py-8">
      <div className="flex w-full max-w-[400px] flex-col gap-4 rounded-xl border border-line bg-panel p-7">
        <div className="flex items-center gap-2">
          <PixelFlame color={TONE_HEX.braise} scale={2} />
          <span className="font-brand text-[20px] leading-none">hinoko</span>
        </div>
        {challenge.step === 'code' ? <CodeStep onBack={onBack} /> : <SetupStep />}
        <button type="button" className={`${SECONDARY} self-start`} onClick={onBack}>
          {t('twoFactor.signIn.back')}
        </button>
      </div>
      <LanguageSelect className="px-2 py-1 text-[11px] text-muted hover:text-fg" />
    </main>
  )
}

function CodeStep({ onBack }: { onBack: () => void }) {
  const { t } = useTranslation()
  const codeError = useCodeError()
  const verify = useVerifySecondFactor()
  const [code, setCode] = useState('')
  const [recovery, setRecovery] = useState(false)

  const submit = (e: FormEvent) => {
    e.preventDefault()
    if (code.trim()) verify.mutate({ code: code.trim() })
  }
  const expired = verify.error instanceof HttpError && verify.error.status === 410

  return (
    <form onSubmit={submit} className="flex flex-col gap-4">
      <div>
        <h1 className="text-[20px] font-semibold">{t('twoFactor.signIn.title')}</h1>
        <p className="mt-1 text-[11px] text-muted">{recovery ? t('twoFactor.signIn.recoveryHint') : t('twoFactor.signIn.hint')}</p>
      </div>
      <label className="flex flex-col gap-1">
        <span className="text-[11px] text-muted">{recovery ? t('twoFactor.code.recoveryLabel') : t('twoFactor.code.label')}</span>
        <input
          className={FIELD}
          value={code}
          onChange={(e) => {
            setCode(e.target.value)
            verify.reset()
          }}
          {...(recovery ? { autoComplete: 'off' } : { inputMode: 'numeric' as const, autoComplete: 'one-time-code', maxLength: 7 })}
          spellCheck={false}
          autoFocus
          required
        />
      </label>
      <Outcome error={verify.isError ? codeError(verify.error) : null} />
      {expired ? (
        <button type="button" className={BUTTON} onClick={onBack}>
          {t('twoFactor.signIn.back')}
        </button>
      ) : (
        <button type="submit" disabled={!code.trim() || verify.isPending} className="rounded-md bg-braise px-3 py-2 font-medium text-bg transition-opacity disabled:opacity-50">
          {t('twoFactor.signIn.verify')}
        </button>
      )}
      <button
        type="button"
        className="self-start text-[11px] text-muted underline-offset-2 hover:text-fg hover:underline"
        onClick={() => {
          setRecovery(!recovery)
          setCode('')
          verify.reset()
        }}
      >
        {recovery ? t('twoFactor.signIn.useApp') : t('twoFactor.signIn.useRecovery')}
      </button>
    </form>
  )
}

function SetupStep() {
  const { t } = useTranslation()
  const codeError = useCodeError()
  const complete = useCompleteSignIn()
  const [codes, setCodes] = useState<string[] | null>(null)

  return (
    <div className="flex flex-col gap-4">
      <div>
        <h1 className="text-[20px] font-semibold">{t('twoFactor.signIn.setupTitle')}</h1>
        <p className="mt-1 text-[11px] text-muted">{t('twoFactor.signIn.setupHint')}</p>
      </div>
      {codes ? (
        <>
          <RecoveryCodesPanel codes={codes} pending={complete.isPending} onDone={() => complete.mutate({})} />
          <Outcome error={complete.isError ? codeError(complete.error) : null} />
        </>
      ) : (
        <SignInSetupPanel onEnabled={setCodes} />
      )}
    </div>
  )
}

/** The setup, loaded only until it is turned on: the hub refuses it afterwards. */
function SignInSetupPanel({ onEnabled }: { onEnabled: (codes: string[]) => void }) {
  const { t } = useTranslation()
  const codeError = useCodeError()
  const { data: setup, error } = useSignInTwoFactorSetup()
  if (!setup) return <p className="text-muted">{error ? codeError(error) : t('common.loading')}</p>
  return <SetupPanel base="/api/auth/2fa" setup={setup} onEnabled={onEnabled} />
}
