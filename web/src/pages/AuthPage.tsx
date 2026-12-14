import { useState } from 'react'
import { Trans, useTranslation } from 'react-i18next'
import { HttpError, isChallenge, useLogin, useSetup } from '../api/auth'
import { LanguageSelect } from '../components/LanguageSelect'
import { PixelFlame } from '../components/PixelFlame'
import { TONE_HEX } from '../lib/tones'
import { SecondFactorPage } from '../twofactor/SecondFactorPage'

const MIN_PASSWORD = 8

/** Sign-in form, or the first-run form creating the admin account with the setup token of the hub's log. */
export function AuthPage({ setup }: { setup: boolean }) {
  const { t } = useTranslation()
  const login = useLogin()
  const create = useSetup()
  const mutation = setup ? create : login
  const [token, setToken] = useState('')
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [confirm, setConfirm] = useState('')

  const mismatch = setup && confirm !== '' && confirm !== password
  const tooShort = setup && password !== '' && password.length < MIN_PASSWORD
  const invalid =
    mismatch || tooShort || username.trim() === '' || password === '' || (setup && (confirm === '' || token.trim() === ''))

  const submit = (e: React.FormEvent) => {
    e.preventDefault()
    if (invalid) return
    if (setup) create.mutate({ username: username.trim(), password, token: token.trim() })
    else login.mutate({ username: username.trim(), password })
  }

  // Password right, second factor still to give: no session yet.
  if (isChallenge(login.data)) return <SecondFactorPage challenge={login.data} onBack={() => login.reset()} />

  const field =
    'rounded-md border border-line bg-bg px-3 py-2 text-fg outline-none transition-colors focus:border-braise'

  return (
    <main className="flex min-h-screen flex-col items-center justify-center gap-4 px-4">
      <form onSubmit={submit} className="flex w-full max-w-[360px] flex-col gap-4 rounded-xl border border-line bg-panel p-7">
        <div className="flex items-center gap-2">
          <PixelFlame color={TONE_HEX.braise} scale={2} />
          <span className="font-brand text-[20px] leading-none">hinoko</span>
        </div>
        <div>
          <h1 className="text-[20px] font-semibold">{setup ? t('auth.setupTitle') : t('auth.signInTitle')}</h1>
          {setup && <p className="mt-1 text-[11px] text-muted">{t('auth.setupHint')}</p>}
        </div>

        {setup && (
          <label className="flex flex-col gap-1">
            <span className="text-[11px] text-muted">{t('auth.setupToken')}</span>
            <input
              className={`${field} font-mono`}
              value={token}
              onChange={(e) => setToken(e.target.value)}
              autoComplete="off"
              spellCheck={false}
              autoFocus
              required
            />
            <span className="text-[11px] text-muted">
              <Trans i18nKey="auth.setupTokenHint" components={{ code: <code className="font-mono whitespace-nowrap text-fg" /> }} />
            </span>
          </label>
        )}
        <label className="flex flex-col gap-1">
          <span className="text-[11px] text-muted">{t('auth.username')}</span>
          <input
            className={field}
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            autoComplete="username"
            autoFocus={!setup}
            required
          />
        </label>
        <label className="flex flex-col gap-1">
          <span className="text-[11px] text-muted">{t('auth.password')}</span>
          <input
            className={field}
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            autoComplete={setup ? 'new-password' : 'current-password'}
            required
          />
          {tooShort && <span className="text-[11px] text-attention">{t('auth.minLength', { count: MIN_PASSWORD })}</span>}
        </label>
        {setup && (
          <label className="flex flex-col gap-1">
            <span className="text-[11px] text-muted">{t('auth.confirm')}</span>
            <input
              className={field}
              type="password"
              value={confirm}
              onChange={(e) => setConfirm(e.target.value)}
              autoComplete="new-password"
              required
            />
            {mismatch && <span className="text-[11px] text-attention">{t('auth.mismatch')}</span>}
          </label>
        )}

        {mutation.isError && (
          <p role="alert" className="text-[11px] text-panne">
            {mutation.error instanceof HttpError && mutation.error.status === 429
              ? t(mutation.error.message === 'busy' ? 'errors.busy' : 'auth.tooManyAttempts')
              : mutation.error.message === 'invalid_setup_token'
                ? t('auth.wrongSetupToken')
                : t(setup ? 'auth.setupFailed' : 'auth.signInFailed', { message: mutation.error.message })}
          </p>
        )}

        <button
          type="submit"
          disabled={invalid || mutation.isPending}
          className="rounded-md bg-braise px-3 py-2 font-medium text-bg transition-opacity disabled:opacity-50"
        >
          {setup ? t('auth.create') : t('auth.signIn')}
        </button>
      </form>
      <LanguageSelect className="px-2 py-1 text-[11px] text-muted hover:text-fg" />
    </main>
  )
}
