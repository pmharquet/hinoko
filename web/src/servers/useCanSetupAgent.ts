import { useVpnStatus } from '../api/vpn'
import { pageHubUrl } from '../lib/hubAddress'

/**
 * Whether an agent can be given a hub address it will accept (not a
 * clear-text one to a public host): checked before issuing credentials, which
 * cannot be shown again, and which replace the working ones on a rotation.
 */
export function useCanSetupAgent(): boolean {
  const vpn = useVpnStatus()
  return !!vpn?.enabled || pageHubUrl() !== null
}
