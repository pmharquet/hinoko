import { AppWindow } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { useAppTokens, useRevokeAppToken } from '../api/oidc'
import { useAllSessions, useRevokeAnySession } from '../api/security'
import type { AppToken } from '../api/types'
import { AppsPanel } from '../apps/AppsPanel'
import { Empty, ListSection } from '../components/ListSection'
import { Rise } from '../components/Rise'
import { SessionItem } from '../components/SessionItem'
import { useApiError } from '../lib/apiError'
import { useFormat } from '../lib/format'
import { SECONDARY } from '../lib/styles'
import { useNow } from '../lib/useNow'
import { McpTokens } from '../mcp/McpTokens'
import { WorkspaceTwoFactor } from '../twofactor/WorkspaceTwoFactor'

/** How people sign in across the workspace: two-factor, the apps that sign in with hinoko, sessions, app tokens and AI clients' tokens. A project's own apps are also on its page. */
export function SignInPage() {
  const { t } = useTranslation()

  return (
    <div className="flex flex-col gap-6 px-4 pt-7 pb-10 sm:px-6 lg:px-9 lg:pt-9">
      <Rise index={0}>
        <h1 className="text-[26px] leading-[1.3] font-semibold">{t('nav.signIn')}</h1>
      </Rise>
      <Rise index={1}>
        <WorkspaceTwoFactor />
      </Rise>
      <Rise index={2}>
        <AppsPanel />
      </Rise>
      <Rise index={3}>
        <SessionsSection />
      </Rise>
      <Rise index={4}>
        <AppTokensSection />
      </Rise>
      <Rise index={5}>
        <McpTokens all />
      </Rise>
    </div>
  )
}

// ----------------------------------------------------------------- sessions

function SessionsSection() {
  const { t } = useTranslation()
  const errorText = useApiError()
  const now = useNow(30_000)
  const { data: sessions, error } = useAllSessions()
  const revoke = useRevokeAnySession()

  return (
    <ListSection title={t('signIn.sessions.title')} hint={t('signIn.sessions.hint')}>
      {!sessions ? (
        <Empty>{error ? errorText(error) : t('common.loading')}</Empty>
      ) : (
        <ul className="flex flex-col divide-y divide-line">
          {sessions.map((s) => (
            <SessionItem
              key={s.id}
              session={s}
              owner={s.username}
              now={now}
              action={
                !s.current && (
                  <button type="button" className={SECONDARY} disabled={revoke.isPending} onClick={() => revoke.mutate(s.id)}>
                    {t('profile.sessions.signOut')}
                  </button>
                )
              }
            />
          ))}
        </ul>
      )}
      {revoke.error && (
        <p role="alert" className="px-5 pb-4 text-[12px] text-panne">
          {errorText(revoke.error)}
        </p>
      )}
    </ListSection>
  )
}

// --------------------------------------------------------------- app tokens

function AppTokensSection() {
  const { t } = useTranslation()
  const errorText = useApiError()
  const { data: tokens, error } = useAppTokens()
  const revoke = useRevokeAppToken()

  return (
    <ListSection title={t('signIn.appTokens.title')} hint={t('signIn.appTokens.hint')}>
      {!tokens ? (
        <Empty>{error ? errorText(error) : t('common.loading')}</Empty>
      ) : tokens.length === 0 ? (
        <Empty>{t('signIn.appTokens.empty')}</Empty>
      ) : (
        <ul className="flex flex-col divide-y divide-line">
          {tokens.map((token) => (
            <AppTokenRow key={token.id} token={token} revoking={revoke.isPending} onRevoke={() => revoke.mutate(token.id)} />
          ))}
        </ul>
      )}
      {revoke.error && (
        <p role="alert" className="px-5 pb-4 text-[12px] text-panne">
          {errorText(revoke.error)}
        </p>
      )}
    </ListSection>
  )
}

function AppTokenRow({ token, revoking, onRevoke }: { token: AppToken; revoking: boolean; onRevoke: () => void }) {
  const { t } = useTranslation()
  const format = useFormat()
  const now = useNow(30_000)

  return (
    <li className="flex flex-wrap items-center gap-x-4 gap-y-2 px-5 py-3">
      <AppWindow className="size-4 shrink-0 text-muted" strokeWidth={1.5} />
      <div className="min-w-0 flex-1">
        <p className="flex flex-wrap items-center gap-2 font-medium">
          <span className="truncate">{token.app_name}</span>
          <span className="text-[12px] font-normal text-muted">{token.username}</span>
        </p>
        <p className="mt-[2px] text-[11px] text-muted">
          {t('signIn.appTokens.details', {
            device: token.device ?? t('profile.sessions.unknownDevice'),
            created: format.dateTime(token.created_at),
            used: format.ago(token.last_used_at, now),
          })}
          {token.refresh && ` · ${t('signIn.appTokens.refresh')}`}
        </p>
      </div>
      <button type="button" className={SECONDARY} disabled={revoking} onClick={onRevoke}>
        {t('signIn.appTokens.revoke')}
      </button>
    </li>
  )
}
