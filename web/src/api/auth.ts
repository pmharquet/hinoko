import { type QueryClient, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import type { AuthStatus, Credentials, Preferences, UserInfo } from './types'

/** Who is looking at the UI: a hub user, or nobody yet (first account to create, or signed out). */
export type AuthState =
  | { kind: 'setup' }
  | { kind: 'anonymous' }
  | { kind: 'user'; username: string; preferences: Preferences }

export const authKey = ['auth'] as const

/** Error carrying the hub's `{ error, detail? }` answer and HTTP status. */
export class HttpError extends Error {
  status: number
  /** Free-form explanation, e.g. what git printed. */
  detail?: string
  /** The whole answer, for errors that say more (e.g. `DomainsRefused`). */
  body?: unknown

  constructor(message: string, status: number, detail?: string, body?: unknown) {
    super(message)
    this.status = status
    this.detail = detail
    this.body = body
  }
}

export async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    ...init,
    headers: { Accept: 'application/json', ...(init?.body ? { 'Content-Type': 'application/json' } : {}) },
  })
  if (!res.ok) {
    const body = (await res.json().catch(() => null)) as { error?: string; detail?: string } | null
    throw new HttpError(body?.error ?? `HTTP ${res.status}`, res.status, body?.detail, body ?? undefined)
  }
  return res.status === 204 ? (undefined as T) : ((await res.json()) as T)
}

export function useAuth() {
  return useQuery({
    queryKey: authKey,
    retry: false,
    // Fails when the hub is unreachable: the auth gate then shows an error with a retry.
    queryFn: async (): Promise<AuthState> => {
      const status = await request<AuthStatus>('/api/auth/status')
      if (status.user) return { kind: 'user', ...status.user }
      return { kind: status.setup_required ? 'setup' : 'anonymous' }
    },
  })
}

/** Name shown in the sidebar and the greeting. */
export function useUsername(): string {
  const { data } = useAuth()
  return data?.kind === 'user' ? data.username : ''
}

function useSignIn(path: '/api/auth/login' | '/api/auth/setup') {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (credentials: Credentials) =>
      request<UserInfo>(path, { method: 'POST', body: JSON.stringify(credentials) }),
    onSuccess: async (user) => {
      queryClient.removeQueries({ predicate: (q) => q.queryKey[0] !== authKey[0] })
      queryClient.setQueryData<AuthState>(authKey, { kind: 'user', ...user })
    },
  })
}

export const useLogin = () => useSignIn('/api/auth/login')
export const useSetup = () => useSignIn('/api/auth/setup')

/** Drops every cached query and shows the sign-in form. */
export function signedOut(queryClient: QueryClient) {
  queryClient.removeQueries({ predicate: (q) => q.queryKey[0] !== authKey[0] })
  queryClient.setQueryData<AuthState>(authKey, { kind: 'anonymous' })
}

export function useLogout() {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: () => request<void>('/api/auth/logout', { method: 'POST' }),
    onSettled: () => signedOut(queryClient),
  })
}
