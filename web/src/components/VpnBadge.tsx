import { ShieldCheck } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { useVpnStatus } from '../api/vpn'
import { StatusPill } from './StatusPill'

/** State of a server's WireGuard tunnel, shown in the server card's facts. */
export function TunnelState({ up }: { up: boolean }) {
  const { t } = useTranslation()
  return up ? (
    <StatusPill tone="ok" flame bare>
      <span className="font-normal text-fg">{t('status.tunnelUp')}</span>
    </StatusPill>
  ) : (
    <StatusPill tone="attention" flame bare>
      <span className="font-normal text-fg">{t('status.tunnelDown')}</span>
    </StatusPill>
  )
}

/** Whether the hub runs in VPN mode; nothing when it does not. */
export function VpnIndicator() {
  const { t } = useTranslation()
  const vpn = useVpnStatus()
  if (!vpn?.enabled) return null
  return (
    <span className="inline-flex items-center gap-1" title={vpn.hub_address ? t('status.hubAddress', { address: vpn.hub_address }) : undefined}>
      · <ShieldCheck className="size-3" strokeWidth={1.5} />
      {vpn.vpn_only ? t('status.vpnOnly') : t('status.vpnOn')}
    </span>
  )
}
