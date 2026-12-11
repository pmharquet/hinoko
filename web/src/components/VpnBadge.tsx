import { ShieldCheck } from 'lucide-react'
import { useVpnStatus } from '../api/vpn'
import type { ServerSummary } from '../api/types'
import { StatusPill } from './StatusPill'

/** State of a server's WireGuard tunnel; nothing when VPN mode is off or the server has no peer. */
export function TunnelPill({ server }: { server: ServerSummary }) {
  if (server.tunnel_up === undefined) return null
  return server.tunnel_up ? (
    <StatusPill tone="ok" flame bare>Tunnel VPN actif</StatusPill>
  ) : (
    <StatusPill tone="attention" flame bare>Tunnel VPN coupé</StatusPill>
  )
}

/** Whether the hub runs in VPN mode; nothing when it does not. */
export function VpnIndicator() {
  const vpn = useVpnStatus()
  if (!vpn?.enabled) return null
  return (
    <span className="inline-flex items-center gap-1" title={vpn.hub_address ? `Hub joignable sur ${vpn.hub_address}` : undefined}>
      · <ShieldCheck className="size-3" strokeWidth={1.5} />
      {vpn.vpn_only ? 'VPN uniquement' : 'VPN actif'}
    </span>
  )
}
