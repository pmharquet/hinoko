import { useAuth } from '../api/auth'
import { AuthPage } from '../pages/AuthPage'
import { AppShell } from './AppShell'

/** Shows the app once signed in (or in demo mode), the login or setup form otherwise. */
export function AuthGate() {
  const { data } = useAuth()
  if (!data) return <p className="px-4 py-10 text-muted sm:px-6 lg:px-9">Chargement…</p>
  if (data.kind === 'setup' || data.kind === 'anonymous') return <AuthPage setup={data.kind === 'setup'} />
  return <AppShell />
}
