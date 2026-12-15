import { type QueryClient, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import type { AccountRole, AuthStatus, CodeInput, Credentials, Preferences, SetupInput, SignInChallenge, UserInfo } from './types'

/** Who is looking at the UI: a hub user, or nobody yet (first account to create, or signed out). */
export type AuthState =
  | { kind: 'setup' }
  | { kind: 'anonymous' }
  | { kind: 'user'; username: string; role: AccountRole; preferences: Preferences; terminal: boolean }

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
      if (status.user) return { kind: 'user', ...status.user, terminal: status.terminal }
      return { kind: status.setup_required ? 'setup' : 'anonymous' }
    },
  })
}

/** Name shown in the sidebar and the top bar. */
export function useUsername(): string {
  const { data } = useAuth()
  return data?.kind === 'user' ? data.username : ''
}

/** What a sign-in answers: the user, or a challenge when the password was right but a second factor is still to give. */
export type SignInResult = UserInfo | SignInChallenge

export const isChallenge = (result: SignInResult | undefined): result is SignInChallenge => result !== undefined && 'step' in result

/** Every step that ends a sign-in goes through here: the two-step ones answer with the user like the single step does. */
function useSignIn<Body extends object>(path: string) {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (body: Body) => request<SignInResult>(path, { method: 'POST', body: JSON.stringify(body) }),
    onSuccess: async (user) => {
      // No session yet: the second factor comes next.
      if (isChallenge(user)) return
      queryClient.removeQueries({ predicate: (q) => q.queryKey[0] !== authKey[0] })
      // What the hub offers is not in the sign-in's answer.
      const status = await request<AuthStatus>('/api/auth/status').catch(() => null)
      queryClient.setQueryData<AuthState>(authKey, { kind: 'user', ...user, terminal: status?.terminal ?? true })
    },
  })
}

export const useLogin = () => useSignIn<Credentials>('/api/auth/login')
export const useSetup = () => useSignIn<SetupInput>('/api/auth/setup')
/** Second step of a sign-in: a code of the authenticator app, or a recovery code. */
export const useVerifySecondFactor = () => useSignIn<CodeInput>('/api/auth/2fa/verify')
/** Last step of a sign-in that set up the second factor, once the recovery codes are saved. */
export const useCompleteSignIn = () => useSignIn<Record<string, never>>('/api/auth/2fa/complete')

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
