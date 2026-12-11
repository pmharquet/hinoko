import { useTranslation } from 'react-i18next'
import { useAuth } from '../api/auth'
import { AuthPage } from '../pages/AuthPage'
import { AppShell } from './AppShell'
import { HubError } from './HubError'

/** Shows the app only with a real session; the login or setup form, or the hub error, otherwise. */
export function AuthGate() {
  const { t } = useTranslation()
  const { data, isError, isFetching, refetch } = useAuth()
  if (isError) return <HubError onRetry={() => void refetch()} retrying={isFetching} />
  if (!data) return <p className="px-4 py-10 text-muted sm:px-6 lg:px-9">{t('common.loading')}</p>
  if (data.kind === 'setup' || data.kind === 'anonymous') return <AuthPage setup={data.kind === 'setup'} />
  return <AppShell />
}
