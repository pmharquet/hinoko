import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { demoUser } from './demo'
import type { AuthStatus, Credentials, UserInfo } from './types'

/** Who is looking at the UI: a hub user, nobody yet, or the demo (no hub reachable). */
export type AuthState =
  | { kind: 'demo'; username: string }
  | { kind: 'setup' }
  | { kind: 'anonymous' }
  | { kind: 'user'; username: string }

export const authKey = ['auth'] as const

/** Error carrying the hub's `{ error }` message and HTTP status. */
export class HttpError extends Error {
  status: number

  constructor(message: string, status: number) {
    super(message)
    this.status = status
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    ...init,
    headers: { Accept: 'application/json', ...(init?.body ? { 'Content-Type': 'application/json' } : {}) },
  })
  if (!res.ok) {
    const body = (await res.json().catch(() => null)) as { error?: string } | null
    throw new HttpError(body?.error ?? `HTTP ${res.status}`, res.status)
  }
  return res.status === 204 ? (undefined as T) : ((await res.json()) as T)
}

export function useAuth() {
  return useQuery({
    queryKey: authKey,
    retry: false,
    queryFn: async (): Promise<AuthState> => {
      // `?demo` in the URL forces demo mode, like for the servers.
      if (new URLSearchParams(location.search).has('demo')) return { kind: 'demo', username: demoUser.name }
      try {
        const status = await request<AuthStatus>('/api/auth/status')
        if (status.user) return { kind: 'user', username: status.user.username }
        return { kind: status.setup_required ? 'setup' : 'anonymous' }
      } catch {
        // Hub unreachable (or not a hub): demo mode.
        return { kind: 'demo', username: demoUser.name }
      }
    },
  })
}

/** Name shown in the sidebar and the greeting. */
export function useUsername(): string {
  const { data } = useAuth()
  return data && 'username' in data ? data.username : demoUser.name
}

function useSignIn(path: '/api/auth/login' | '/api/auth/setup') {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (credentials: Credentials) =>
      request<UserInfo>(path, { method: 'POST', body: JSON.stringify(credentials) }),
    onSuccess: async (user) => {
      queryClient.removeQueries({ predicate: (q) => q.queryKey[0] !== authKey[0] })
      queryClient.setQueryData<AuthState>(authKey, { kind: 'user', username: user.username })
    },
  })
}

export const useLogin = () => useSignIn('/api/auth/login')
export const useSetup = () => useSignIn('/api/auth/setup')

export function useLogout() {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: () => request<void>('/api/auth/logout', { method: 'POST' }),
    onSettled: () => {
      queryClient.removeQueries({ predicate: (q) => q.queryKey[0] !== authKey[0] })
      queryClient.setQueryData<AuthState>(authKey, { kind: 'anonymous' })
    },
  })
}
