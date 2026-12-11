import { ShieldCheck } from 'lucide-react'
import { useVpnStatus } from '../api/vpn'
import { StatusPill } from './StatusPill'

/** State of a server's WireGuard tunnel, shown in the server card's facts. */
export function TunnelState({ up }: { up: boolean }) {
  return up ? (
    <StatusPill tone="ok" flame bare>
      <span className="font-normal text-fg">Tunnel actif</span>
    </StatusPill>
  ) : (
    <StatusPill tone="attention" flame bare>
      <span className="font-normal text-fg">Tunnel coupé</span>
    </StatusPill>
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
