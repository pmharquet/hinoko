import { useState } from 'react'
import { useLogin, useSetup } from '../api/auth'
import { PixelFlame } from '../components/PixelFlame'
import { TONE_HEX } from '../lib/tones'

const MIN_PASSWORD = 8

/** Sign-in form, or the first-run form creating the admin account. */
export function AuthPage({ setup }: { setup: boolean }) {
  const login = useLogin()
  const create = useSetup()
  const mutation = setup ? create : login
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [confirm, setConfirm] = useState('')

  const mismatch = setup && confirm !== '' && confirm !== password
  const tooShort = setup && password !== '' && password.length < MIN_PASSWORD
  const invalid = mismatch || tooShort || username.trim() === '' || password === '' || (setup && confirm === '')

  const submit = (e: React.FormEvent) => {
    e.preventDefault()
    if (!invalid) mutation.mutate({ username: username.trim(), password })
  }

  const field =
    'rounded-md border border-line bg-bg px-3 py-2 text-fg outline-none transition-colors focus:border-braise'

  return (
    <main className="grid min-h-screen place-items-center px-4">
      <form onSubmit={submit} className="flex w-full max-w-[360px] flex-col gap-4 rounded-xl border border-line bg-panel p-7">
        <div className="flex items-center gap-2">
          <PixelFlame color={TONE_HEX.braise} scale={2} />
          <span className="font-brand text-[20px] leading-none">hinoko</span>
        </div>
        <div>
          <h1 className="text-[20px] font-semibold">{setup ? 'Créer le compte administrateur' : 'Connexion'}</h1>
          {setup && <p className="mt-1 text-[11px] text-muted">Première utilisation : choisissez vos identifiants.</p>}
        </div>

        <label className="flex flex-col gap-1">
          <span className="text-[11px] text-muted">Nom d’utilisateur</span>
          <input
            className={field}
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            autoComplete="username"
            autoFocus
            required
          />
        </label>
        <label className="flex flex-col gap-1">
          <span className="text-[11px] text-muted">Mot de passe</span>
          <input
            className={field}
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            autoComplete={setup ? 'new-password' : 'current-password'}
            required
          />
          {tooShort && <span className="text-[11px] text-attention">{MIN_PASSWORD} caractères minimum.</span>}
        </label>
        {setup && (
          <label className="flex flex-col gap-1">
            <span className="text-[11px] text-muted">Confirmer le mot de passe</span>
            <input
              className={field}
              type="password"
              value={confirm}
              onChange={(e) => setConfirm(e.target.value)}
              autoComplete="new-password"
              required
            />
            {mismatch && <span className="text-[11px] text-attention">Les mots de passe sont différents.</span>}
          </label>
        )}

        {mutation.isError && (
          <p role="alert" className="text-[11px] text-panne">
            {setup ? 'Création impossible' : 'Identifiants incorrects'} ({mutation.error.message}).
          </p>
        )}

        <button
          type="submit"
          disabled={invalid || mutation.isPending}
          className="rounded-md bg-braise px-3 py-2 font-medium text-bg transition-opacity disabled:opacity-50"
        >
          {setup ? 'Créer le compte' : 'Se connecter'}
        </button>
      </form>
    </main>
  )
}
