import { useQuery } from '@tanstack/react-query'
import { request } from './auth'
import type { AttackRange, AttackReport } from './types'

/** The attempts to get in of a period, on one server or on every server and the hub. */
export function useAttacks(range: AttackRange, server?: string) {
  const query = new URLSearchParams({ range, ...(server ? { server } : {}) })
  return useQuery({
    queryKey: ['attacks', range, server ?? null],
    queryFn: () => request<AttackReport>(`/api/attacks?${query}`),
    refetchInterval: 60_000,
    placeholderData: (previous) => previous,
  })
}
