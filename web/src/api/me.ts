import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { type AuthState, authKey, request, signedOut } from './auth'
import type { AccountDeletion, PasswordChange, Profile, ProfileUpdate, SessionInfo } from './types'

/** The signed-in user's own account (`/api/me`). */
const profileKey = ['me'] as const
const sessionsKey = ['me', 'sessions'] as const

const json = (method: string, body: unknown): RequestInit => ({ method, body: JSON.stringify(body) })

export function useProfile() {
  return useQuery({ queryKey: profileKey, queryFn: () => request<Profile>('/api/me') })
}

export function useUpdateProfile() {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (update: ProfileUpdate) => request<Profile>('/api/me', json('PATCH', update)),
    onSuccess: (profile) => {
      queryClient.setQueryData(profileKey, profile)
      queryClient.setQueryData<AuthState>(authKey, (auth) =>
        auth?.kind === 'user' ? { ...auth, username: profile.username, preferences: profile.preferences } : auth,
      )
    },
  })
}

export function useChangePassword() {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (change: PasswordChange) => request<void>('/api/me/password', json('POST', change)),
    // The other sessions were signed out.
    onSuccess: () => queryClient.invalidateQueries({ queryKey: sessionsKey }),
  })
}

export function useSessions() {
  return useQuery({ queryKey: sessionsKey, queryFn: () => request<SessionInfo[]>('/api/me/sessions') })
}

/** Signs out one other session, or every other one without an id. */
export function useRevokeSessions() {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (id?: string) => request<void>(id ? `/api/me/sessions/${id}` : '/api/me/sessions', { method: 'DELETE' }),
    onSettled: () => queryClient.invalidateQueries({ queryKey: sessionsKey }),
  })
}

export function useDeleteAccount() {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (deletion: AccountDeletion) => request<void>('/api/me', json('DELETE', deletion)),
    onSuccess: () => signedOut(queryClient),
  })
}
