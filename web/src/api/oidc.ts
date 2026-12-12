import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { request } from './auth'
import type { AppToken, NewOidcApp, OidcApp, OidcAppSecret, OidcAppUpdate, OidcApps } from './types'

const appsKey = ['oidc', 'apps'] as const
const appTokensKey = ['security', 'app-tokens'] as const

const json = (method: string, body: unknown): RequestInit => ({ method, body: JSON.stringify(body) })

/** The apps that sign in with hinoko accounts, and the issuer (none while the provider is off). */
export function useOidcApps() {
  return useQuery({ queryKey: appsKey, queryFn: () => request<OidcApps>('/api/oidc/apps') })
}

/** Refreshes the apps and, as what they hold may have changed, the app tokens. */
function useInvalidate() {
  const queryClient = useQueryClient()
  return () => Promise.all([queryClient.invalidateQueries({ queryKey: appsKey }), queryClient.invalidateQueries({ queryKey: appTokensKey })])
}

/** Answers the app and its secret, shown once (none for a public app). */
export function useCreateOidcApp() {
  const invalidate = useInvalidate()
  return useMutation({
    mutationFn: (app: NewOidcApp) => request<OidcAppSecret>('/api/oidc/apps', json('POST', app)),
    onSuccess: invalidate,
  })
}

export function useUpdateOidcApp() {
  const invalidate = useInvalidate()
  return useMutation({
    mutationFn: ({ id, ...update }: OidcAppUpdate & { id: string }) => request<OidcApp>(`/api/oidc/apps/${id}`, json('PUT', update)),
    onSuccess: invalidate,
  })
}

/** A new secret, shown once; the old one stops working at once. */
export function useRotateOidcSecret() {
  const invalidate = useInvalidate()
  return useMutation({
    mutationFn: (id: string) => request<OidcAppSecret>(`/api/oidc/apps/${id}/secret`, { method: 'POST' }),
    onSuccess: invalidate,
  })
}

export function useDeleteOidcApp() {
  const invalidate = useInvalidate()
  return useMutation({
    mutationFn: (id: string) => request<void>(`/api/oidc/apps/${id}`, { method: 'DELETE' }),
    onSuccess: invalidate,
  })
}

/** What apps hold, per account and hub session. */
export function useAppTokens() {
  return useQuery({ queryKey: appTokensKey, queryFn: () => request<AppToken[]>('/api/security/app-tokens'), refetchInterval: 30_000 })
}

export function useRevokeAppToken() {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (id: string) => request<void>(`/api/security/app-tokens/${id}`, { method: 'DELETE' }),
    onSettled: () => queryClient.invalidateQueries({ queryKey: appTokensKey }),
  })
}
