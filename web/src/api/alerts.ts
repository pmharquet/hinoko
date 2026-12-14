import { type QueryClient, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { request } from './auth'
import type { Alert, AlertSeverity, NewNotificationChannel, NotificationChannel, NotificationChannelUpdate } from './types'

export const alertsKey = ['alerts'] as const
const channelsKey = ['notification-channels'] as const

const RANK: Record<AlertSeverity, number> = { critical: 0, warning: 1, info: 2 }

/** The most severe first, then the newest. */
export const byUrgency = (a: Alert, b: Alert) => RANK[a.severity] - RANK[b.severity] || Date.parse(b.opened_at) - Date.parse(a.opened_at)

/** The open alerts, the most severe first; kept up to date by the live event stream. */
export function useAlerts() {
  return useQuery({ queryKey: alertsKey, queryFn: () => request<Alert[]>('/api/alerts') })
}

/** An alert opened, changed or resolved. */
export function alertUpdated(queryClient: QueryClient, alert: Alert) {
  queryClient.setQueryData<Alert[]>(alertsKey, (list) => {
    if (!list) return list
    const others = list.filter((a) => a.id !== alert.id)
    return alert.resolved_at ? others : [...others, alert].sort(byUrgency)
  })
}

/** The workspace's notification channels, without their secrets. */
export function useChannels() {
  return useQuery({ queryKey: channelsKey, queryFn: () => request<NotificationChannel[]>('/api/notification-channels') })
}

const json = (method: string, body: unknown): RequestInit => ({ method, body: JSON.stringify(body) })

export function useCreateChannel() {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (channel: NewNotificationChannel) => request<NotificationChannel>('/api/notification-channels', json('POST', channel)),
    onSuccess: (channel) => queryClient.setQueryData<NotificationChannel[]>(channelsKey, (list) => list && [...list, channel]),
  })
}

export function useUpdateChannel(id: string) {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (update: NotificationChannelUpdate) => request<NotificationChannel>(`/api/notification-channels/${id}`, json('PATCH', update)),
    onSuccess: (channel) => queryClient.setQueryData<NotificationChannel[]>(channelsKey, (list) => list?.map((c) => (c.id === channel.id ? channel : c))),
  })
}

export function useDeleteChannel() {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (id: string) => request<void>(`/api/notification-channels/${id}`, { method: 'DELETE' }),
    onSuccess: (_, id) => queryClient.setQueryData<NotificationChannel[]>(channelsKey, (list) => list?.filter((c) => c.id !== id)),
  })
}

/** Sends a test message to the channel; fails with `delivery_failed` and what went wrong. */
export function useTestChannel(id: string) {
  return useMutation({
    mutationFn: () => request<void>(`/api/notification-channels/${id}/test`, { method: 'POST' }),
  })
}
