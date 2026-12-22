import { lazy, Suspense, useEffect } from 'react'
import { useTranslation } from 'react-i18next'
import { useAuth } from '../api/auth'
import { isLocale, setLocale } from '../i18n'
import { AppShell } from './AppShell'
import { HubError } from './HubError'

const AuthPage = lazy(() => import('../pages/AuthPage').then((m) => ({ default: m.AuthPage })))
const MemberShell = lazy(() => import('./MemberShell').then((m) => ({ default: m.MemberShell })))

/**
 * Where to go once signed in (`?next=`): a path of the hub, never another
 * site (`//host`, a backslash, or a control character browsers drop).
 */
function nextPath(): string | null {
  const next = new URLSearchParams(window.location.search).get('next')
  if (!next?.startsWith('/') || next.startsWith('//') || next.includes('\\')) return null
  return [...next].some((c) => c.charCodeAt(0) < 0x20 || c.charCodeAt(0) === 0x7f) ? null : next
}

/** Shows the app only with a real session (its profile alone for a member); the login or setup form, or the hub error, otherwise. */
export function AuthGate() {
  const { t } = useTranslation()
  const { data, isError, isFetching, refetch } = useAuth()
  // The language saved on the account wins over this browser's choice; with
  // none saved, the browser's choice stays.
  const accountLocale = data?.kind === 'user' ? data.preferences.locale : null
  useEffect(() => {
    if (isLocale(accountLocale)) setLocale(accountLocale)
  }, [accountLocale])
  const next = data?.kind === 'user' ? nextPath() : null
  useEffect(() => {
    if (next) window.location.assign(next)
  }, [next])
  if (isError && !data) return <HubError onRetry={() => void refetch()} retrying={isFetching} />
  if (!data || next) return <p className="px-4 py-10 text-muted sm:px-6 lg:px-9">{t('common.loading')}</p>
  if (data.kind === 'setup' || data.kind === 'anonymous') {
    return (
      <Suspense fallback={null}>
        <AuthPage setup={data.kind === 'setup'} />
      </Suspense>
    )
  }
  // A member reaches only its profile: the rest of the hub is for administrators.
  if (data.role === 'member') {
    return (
      <Suspense fallback={null}>
        <MemberShell />
      </Suspense>
    )
  }
  return <AppShell />
}
