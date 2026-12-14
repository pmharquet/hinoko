import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { request } from './auth'
import type { CodeInput, PasswordAndCode, RecoveryCodes, TwoFactorEnrollment, TwoFactorReset, TwoFactorSetup, TwoFactorStatus } from './types'

/** Two-factor authentication: the signed-in account's (`/api/me/2fa`) and the second step of a sign-in (`/api/auth/2fa`). */
export type TwoFactorBase = '/api/me/2fa' | '/api/auth/2fa'

const statusKey = ['me', '2fa'] as const
const setupKey = ['2fa', 'setup'] as const
const membersKey = ['users'] as const

const post = (body?: unknown): RequestInit => ({ method: 'POST', body: JSON.stringify(body ?? {}) })

export function useTwoFactorStatus() {
  return useQuery({ queryKey: statusKey, queryFn: () => request<TwoFactorStatus>('/api/me/2fa') })
}

/**
 * The secret and QR code to scan, while signing in to an account that must set
 * it up. The hub gives the same secret until a first code confirms it, so
 * asking again is harmless.
 */
export function useSignInTwoFactorSetup() {
  return useQuery({
    queryKey: setupKey,
    queryFn: () => request<TwoFactorSetup>('/api/auth/2fa/setup', post()),
    staleTime: Infinity,
    gcTime: 0,
    retry: false,
  })
}

/** The secret and QR code to scan, for the signed-in account: it asks for the password first. */
export function useStartTwoFactorSetup() {
  return useMutation({
    mutationFn: (input: TwoFactorEnrollment) => request<TwoFactorSetup>('/api/me/2fa/setup', post(input)),
  })
}

/** Turns it on with a first code; answers the recovery codes, shown once. */
export function useEnableTwoFactor(base: TwoFactorBase) {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (input: CodeInput) => request<RecoveryCodes>(`${base}/enable`, post(input)),
    onSuccess: () => {
      queryClient.removeQueries({ queryKey: setupKey })
      void queryClient.invalidateQueries({ queryKey: statusKey })
      void queryClient.invalidateQueries({ queryKey: membersKey })
    },
  })
}

export function useDisableTwoFactor() {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (input: PasswordAndCode) => request<void>('/api/me/2fa/disable', post(input)),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: statusKey })
      void queryClient.invalidateQueries({ queryKey: membersKey })
    },
  })
}

export function useRegenerateRecoveryCodes() {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (input: PasswordAndCode) => request<RecoveryCodes>('/api/me/2fa/recovery-codes', post(input)),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: statusKey }),
  })
}

/** Removes another account's two-factor authentication. */
export function useResetTwoFactor() {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: ({ id, ...input }: TwoFactorReset & { id: string }) => request<void>(`/api/users/${id}/2fa/reset`, post(input)),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: membersKey }),
  })
}
