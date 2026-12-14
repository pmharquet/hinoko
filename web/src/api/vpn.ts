import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { request } from './auth'
import type { TunnelZones, TunnelZonesUpdate, VpnStatus } from './types'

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

export const tunnelZonesKey = ['vpn', 'zones'] as const

/** The tunnel's zones and when its root certificate is replaced; only asked for in VPN mode (`enabled`). */
export function useTunnelZones(enabled: boolean) {
  return useQuery({
    queryKey: tunnelZonesKey,
    queryFn: () => request<TunnelZones>('/api/vpn/zones'),
    enabled,
  })
}

/** Replaces the tunnel's zones: other zones make a new root certificate. */
export function useSetTunnelZones() {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (update: TunnelZonesUpdate) => request<TunnelZones>('/api/vpn/zones', { method: 'PUT', body: JSON.stringify(update) }),
    onSuccess: (zones) => {
      queryClient.setQueryData(tunnelZonesKey, zones)
      // Each protected project says which of its domains are outside them.
      void queryClient.invalidateQueries({ queryKey: ['gate'] })
    },
  })
}
