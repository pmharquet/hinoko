/** The messages a failed sign-in or first-run setup can show. */
export type AuthErrorKey =
  | 'errors.busy'
  | 'auth.tooManyAttempts'
  | 'auth.wrongSetupToken'
  | 'auth.setupDone'
  | 'auth.signInFailed'
  | 'auth.setupFailed'
  | 'auth.signInError'

/**
 * What to say when the sign-in form (or, with `setup`, the first-run form)
 * fails, from the hub's HTTP status and error. `details`: the hub's own
 * message is worth showing in the details, for an error the UI doesn't know.
 */
export function authError(setup: boolean, status: number, error: string): { key: AuthErrorKey; details: boolean } {
  if (status === 429) return { key: error === 'busy' ? 'errors.busy' : 'auth.tooManyAttempts', details: false }
  if (error === 'invalid_setup_token') return { key: 'auth.wrongSetupToken', details: false }
  if (setup && status === 409) return { key: 'auth.setupDone', details: false }
  if (!setup && status === 401) return { key: 'auth.signInFailed', details: false }
  return { key: setup ? 'auth.setupFailed' : 'auth.signInError', details: true }
}
