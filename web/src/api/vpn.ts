import { useQuery } from '@tanstack/react-query'
import type { VpnStatus } from './types'

/** The query of the hub's VPN mode. */
export function useVpnQuery() {
  return useQuery({
    queryKey: ['vpn'],
    queryFn: async (): Promise<VpnStatus> => {
      const res = await fetch('/api/vpn', { headers: { Accept: 'application/json' } })
      if (!res.ok) throw new Error(`/api/vpn: HTTP ${res.status}`)
      return (await res.json()) as VpnStatus
    },
    retry: false,
    staleTime: 60_000,
  })
}

/** VPN mode of the hub; undefined while loading or when the hub is unreachable. */
export function useVpnStatus() {
  return useVpnQuery().data
}
