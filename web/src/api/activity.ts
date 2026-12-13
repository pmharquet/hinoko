import { type QueryClient, useInfiniteQuery, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { request } from './auth'
import type { ActivityKind, ActivityPage, ActivityUnread } from './types'

export const activityKey = ['activity'] as const
const unreadKey = ['activity', 'unread'] as const

export interface ActivityFilters {
  server?: string
  project?: string
  kind?: ActivityKind
}

const query = (params: Record<string, string | number | undefined>) => {
  const search = new URLSearchParams()
  for (const [key, value] of Object.entries(params)) if (value !== undefined) search.set(key, String(value))
  return search.size > 0 ? `?${search}` : ''
}

/** The latest entries, newest first; kept up to date by the live event stream. */
export function useRecentActivity(limit: number) {
  return useQuery({
    queryKey: [...activityKey, 'recent', limit],
    queryFn: () => request<ActivityPage>(`/api/activity${query({ limit })}`),
  })
}

/** The journal page by page, newest first, with filters; kept up to date live. */
export function useActivity(filters: ActivityFilters) {
  return useInfiniteQuery({
    queryKey: [...activityKey, 'list', filters],
    initialPageParam: undefined as number | undefined,
    queryFn: ({ pageParam }) => request<ActivityPage>(`/api/activity${query({ ...filters, before: pageParam, limit: 50 })}`),
    getNextPageParam: (page) => page.next_before ?? undefined,
  })
}

/** How many entries the account has not marked as seen. */
export function useUnreadActivity() {
  return useQuery({
    queryKey: unreadKey,
    queryFn: () => request<ActivityUnread>('/api/activity/unread').then((u) => u.count),
  })
}

/** Marks everything up to now as seen, for the account. */
export function useMarkActivitySeen() {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: () => request<void>('/api/activity/seen', { method: 'POST' }),
    onSuccess: () => queryClient.setQueryData(unreadKey, 0),
  })
}

/** A new entry was recorded: every list and the unread count are stale. */
export function activityRecorded(queryClient: QueryClient) {
  void queryClient.invalidateQueries({ queryKey: activityKey })
}
