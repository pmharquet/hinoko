import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { request } from './auth'
import type { About, Member, MemberAccess, MemberDeletion, NewMember, Settings, SettingsUpdate } from './types'

const settingsKey = ['settings'] as const
const aboutKey = ['settings', 'about'] as const
const membersKey = ['users'] as const

const json = (method: string, body: unknown): RequestInit => ({ method, body: JSON.stringify(body) })

/** Hub-wide settings. */
export function useSettings() {
  return useQuery({ queryKey: settingsKey, queryFn: () => request<Settings>('/api/settings') })
}

/** The workspace's name, or the translated default until one is chosen. */
export function useWorkspaceName(): string {
  const { t } = useTranslation()
  const { data } = useSettings()
  return data?.workspace_name || t('shell.workspace')
}

export function useUpdateSettings() {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (update: SettingsUpdate) => request<Settings>('/api/settings', json('PATCH', update)),
    onSuccess: (settings) => queryClient.setQueryData(settingsKey, settings),
  })
}

export function useAbout() {
  return useQuery({ queryKey: aboutKey, queryFn: () => request<About>('/api/settings/about') })
}

export function useMembers() {
  return useQuery({ queryKey: membersKey, queryFn: () => request<Member[]>('/api/users') })
}

export function useCreateMember() {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (member: NewMember) => request<Member>('/api/users', json('POST', member)),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: membersKey }),
  })
}

/** Changes another account's role and projects; taking a right away signs it out everywhere. */
export function useSetMemberAccess() {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: ({ id, ...access }: MemberAccess & { id: string }) => request<Member>(`/api/users/${id}/access`, json('PUT', access)),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: membersKey }),
  })
}

export function useDeleteMember() {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: ({ id, ...deletion }: MemberDeletion & { id: string }) => request<void>(`/api/users/${id}`, json('DELETE', deletion)),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: membersKey }),
  })
}
