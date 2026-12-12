import { useQueryClient } from '@tanstack/react-query'
import { AppWindow, KeyRound } from 'lucide-react'
import { type ReactNode, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useServers } from '../api/hub'
import { useAppTokens, useRevokeAppToken } from '../api/oidc'
import { usePendingServers } from '../api/servers'
import { tokensKey, useAgentTokens, useAllSessions, useHardening, useRevokeAnySession, useSignIns } from '../api/security'
import type { AgentTokenInfo, AppToken, ServerSummary, SignInAttempt } from '../api/types'
import { useVpnStatus } from '../api/vpn'
import { HubError } from '../components/HubError'
import { Panel } from '../components/Panel'
import { Rise } from '../components/Rise'
import { SessionItem } from '../components/SessionItem'
import { type Tone, StatusPill } from '../components/StatusPill'
import { useApiError } from '../lib/apiError'
import { useFormat } from '../lib/format'
import { SECONDARY } from '../lib/styles'
import { useNow } from '../lib/useNow'
import { RotateTokenDialog } from '../servers/ServerDialogs'
import { SecurityTwoFactor } from '../twofactor/SecurityTwoFactor'

/** Sign-in journal, sessions of every account, agent tokens and how the hub is hardened. */
export function SecurityPage() {
  const { t } = useTranslation()
  const { isError, isFetching, refetch, data } = useSignIns()

  if (isError && !data) return <HubError onRetry={() => void refetch()} retrying={isFetching} />

  return (
    <div className="flex flex-col gap-6 px-4 pt-7 pb-10 sm:px-6 lg:px-9 lg:pt-9">
      <Rise index={0}>
        <h1 className="text-[26px] leading-[1.3] font-semibold">{t('nav.security')}</h1>
      </Rise>
      <Rise index={1}>
        <HardeningSection />
      </Rise>
      <Rise index={2}>
        <SecurityTwoFactor />
      </Rise>
      <Rise index={3}>
        <SignInsSection />
      </Rise>
      <Rise index={4}>
        <SessionsSection />
      </Rise>
      <Rise index={5}>
        <TokensSection />
      </Rise>
      <Rise index={5}>
        <AppTokensSection />
      </Rise>
    </div>
  )
}

function Section({ title, hint, children }: { title: string; hint: string; children: ReactNode }) {
  return (
    <Panel>
      <div className="border-b border-line px-5 py-4">
        <h2 className="text-[14px] font-medium">{title}</h2>
        <p className="mt-1 text-[12px] text-muted">{hint}</p>
      </div>
      {children}
    </Panel>
  )
}

function Empty({ children }: { children: ReactNode }) {
  return <p className="px-5 py-4 text-muted">{children}</p>
}

// ---------------------------------------------------------------- hardening

function HardeningSection() {
  const { t } = useTranslation()
  const vpn = useVpnStatus()
  const { data: hardening } = useHardening()

  const rows: { key: string; title: string; state?: { label: string; tone: Tone }; body: string; docs: string }[] = [
    {
      key: 'vpn',
      title: t('security.hardening.vpn.title'),
      state: vpn && (vpn.vpn_only ? { label: t('status.vpnOnly'), tone: 'ok' } : vpn.enabled ? { label: t('status.vpnOn'), tone: 'ok' } : { label: t('security.hardening.off'), tone: 'veille' }),
      body: t('security.hardening.vpn.body'),
      docs: 'docs/vpn.md',
    },
    {
      key: 'cookie',
      title: t('security.hardening.cookie.title'),
      state: hardening && (hardening.secure_cookie ? { label: t('security.hardening.on'), tone: 'ok' } : { label: t('security.hardening.off'), tone: 'surveiller' }),
      body: t('security.hardening.cookie.body'),
      docs: 'docs/production.md',
    },
    {
      key: 'proxy',
      title: t('security.hardening.proxy.title'),
      state: hardening && { label: hardening.trust_proxy ? t('security.hardening.on') : t('security.hardening.off'), tone: 'veille' },
      body: t('security.hardening.proxy.body'),
      docs: 'docs/production.md',
    },
  ]

  return (
    <Section title={t('security.hardening.title')} hint={t('security.hardening.hint')}>
      <ul className="flex flex-col divide-y divide-line">
        {rows.map((row) => (
          <li key={row.key} className="flex flex-wrap items-start gap-x-4 gap-y-2 px-5 py-3">
            <div className="min-w-0 flex-1">
              <p className="font-medium">{row.title}</p>
              <p className="mt-[2px] text-[12px] text-muted">{row.body}</p>
              <p className="mt-[2px] text-[11px] text-muted">{t('security.hardening.docs', { file: row.docs })}</p>
            </div>
            {row.state ? (
              <StatusPill tone={row.state.tone} flame>
                {row.state.label}
              </StatusPill>
            ) : (
              <span className="text-muted">{t('common.loading')}</span>
            )}
          </li>
        ))}
      </ul>
    </Section>
  )
}

// ----------------------------------------------------------------- sign-ins

function SignInsSection() {
  const { t } = useTranslation()
  const { data: journal } = useSignIns()
  const now = useNow(30_000)

  return (
    <Section title={t('security.signIns.title')} hint={t('security.signIns.hint')}>
      {!journal ? (
        <Empty>{t('common.loading')}</Empty>
      ) : (
        <>
          {journal.throttled.length > 0 && (
            <div className="border-b border-line bg-panne/6 px-5 py-3">
              <p className="font-medium text-panne">{t('security.signIns.refused')}</p>
              <ul className="mt-1 flex flex-col gap-[2px] text-[12px]">
                {journal.throttled.map((c) => (
                  <li key={c.client}>
                    <span className="font-mono">{c.client}</span>
                    <span className="text-muted">
                      {' · '}
                      {t('security.signIns.failures', { count: c.failures })}
                      {' · '}
                      {t('security.signIns.retryIn', { minutes: Math.max(1, Math.ceil(c.retry_after_secs / 60)) })}
                    </span>
                  </li>
                ))}
              </ul>
            </div>
          )}
          {journal.attempts.length === 0 ? (
            <Empty>{t('security.signIns.empty')}</Empty>
          ) : (
            <ol className="flex flex-col divide-y divide-line">
              {journal.attempts.map((a, i) => (
                <AttemptRow key={`${a.at}-${i}`} attempt={a} now={now} />
              ))}
            </ol>
          )}
        </>
      )}
    </Section>
  )
}

function AttemptRow({ attempt, now }: { attempt: SignInAttempt; now: number }) {
  const { t } = useTranslation()
  const format = useFormat()
  return (
    <li className="flex flex-wrap items-center gap-x-4 gap-y-1 px-5 py-3">
      <div className="min-w-0 flex-1">
        <p className="truncate font-medium">
          {attempt.username || t('security.signIns.noUsername')}
          {attempt.host && <span className="font-normal text-muted"> · {t('security.signIns.through', { host: attempt.host })}</span>}
        </p>
        <p className="mt-[2px] truncate text-[11px] text-muted" title={attempt.user_agent ?? undefined}>
          <span className="font-mono">{attempt.client}</span> · {attempt.user_agent ?? t('security.signIns.unknownAgent')}
        </p>
      </div>
      <span className="text-[11px] text-muted" title={format.dateTime(attempt.at)}>
        {format.ago(attempt.at, now)}
      </span>
      <StatusPill tone={attempt.success ? 'ok' : 'panne'} flame>
        {attempt.success ? t('security.signIns.success') : attempt.step === 'second_factor' ? t('security.signIns.failureSecondFactor') : t('security.signIns.failure')}
      </StatusPill>
    </li>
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
    <Section title={t('security.sessions.title')} hint={t('security.sessions.hint')}>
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
    </Section>
  )
}

// ------------------------------------------------------------------- tokens

function TokensSection() {
  const { t } = useTranslation()
  const queryClient = useQueryClient()
  const { data: tokens, error } = useAgentTokens()
  const { data: servers = [] } = useServers()
  const { data: pending = [] } = usePendingServers()
  const errorText = useApiError()
  const [rotating, setRotating] = useState<{ server?: ServerSummary; pending?: string } | null>(null)

  const rotate = (token: AgentTokenInfo) => {
    const server = servers.find((s) => s.name === token.server_name)
    if (server) setRotating({ server })
    else if (pending.some((p) => p.name === token.server_name)) setRotating({ pending: token.server_name })
  }
  const canRotate = (token: AgentTokenInfo) => servers.some((s) => s.name === token.server_name) || pending.some((p) => p.name === token.server_name)

  return (
    <Section title={t('security.tokens.title')} hint={t('security.tokens.hint')}>
      {!tokens ? (
        <Empty>{error ? errorText(error) : t('common.loading')}</Empty>
      ) : tokens.length === 0 ? (
        <Empty>{t('security.tokens.empty')}</Empty>
      ) : (
        <ul className="flex flex-col divide-y divide-line">
          {tokens.map((token) => (
            <TokenRow key={token.server_name} token={token} onRotate={canRotate(token) ? () => rotate(token) : undefined} />
          ))}
        </ul>
      )}
      {rotating && (
        <RotateTokenDialog
          server={rotating.server}
          pending={rotating.pending}
          onClose={() => {
            setRotating(null)
            void queryClient.invalidateQueries({ queryKey: tokensKey })
          }}
        />
      )}
    </Section>
  )
}

function TokenRow({ token, onRotate }: { token: AgentTokenInfo; onRotate?: () => void }) {
  const { t } = useTranslation()
  const format = useFormat()
  const now = useNow(30_000)
  const revoked = token.revoked_at !== null

  return (
    <li className="flex flex-wrap items-center gap-x-4 gap-y-2 px-5 py-3">
      <KeyRound className="size-4 shrink-0 text-muted" strokeWidth={1.5} />
      <div className="min-w-0 flex-1">
        <p className="truncate font-medium">{token.server_name}</p>
        <p className="mt-[2px] text-[11px] text-muted">
          {t('security.tokens.issued', { date: format.dateTime(token.created_at) })}
          {token.rotated_at && ` · ${t('security.tokens.rotated', { date: format.dateTime(token.rotated_at) })}`}
          {' · '}
          {token.last_used ? t('security.tokens.lastUsed', { when: format.ago(token.last_used, now) }) : t('security.tokens.neverUsed')}
        </p>
      </div>
      <StatusPill tone={revoked ? 'panne' : 'ok'} flame>
        {revoked ? t('security.tokens.revoked') : t('security.tokens.active')}
      </StatusPill>
      {onRotate && (
        <button type="button" className={SECONDARY} onClick={onRotate}>
          {t('security.tokens.rotate')}
        </button>
      )}
    </li>
  )
}

// --------------------------------------------------------------- app tokens

function AppTokensSection() {
  const { t } = useTranslation()
  const errorText = useApiError()
  const { data: tokens, error } = useAppTokens()
  const revoke = useRevokeAppToken()

  return (
    <Section title={t('security.appTokens.title')} hint={t('security.appTokens.hint')}>
      {!tokens ? (
        <Empty>{error ? errorText(error) : t('common.loading')}</Empty>
      ) : tokens.length === 0 ? (
        <Empty>{t('security.appTokens.empty')}</Empty>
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
    </Section>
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
          {t('security.appTokens.details', {
            device: token.device ?? t('profile.sessions.unknownDevice'),
            created: format.dateTime(token.created_at),
            used: format.ago(token.last_used_at, now),
          })}
          {token.refresh && ` · ${t('security.appTokens.refresh')}`}
        </p>
      </div>
      <button type="button" className={SECONDARY} disabled={revoking} onClick={onRevoke}>
        {t('security.appTokens.revoke')}
      </button>
    </li>
  )
}
