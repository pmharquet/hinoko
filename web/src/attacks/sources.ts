import type { AttackKind, AttackSource } from '../api/types'
import { TONE_HEX } from '../lib/tones'

/** The colour of each source, in the timeline and the kinds. */
export const SOURCES: { key: AttackSource; color: string }[] = [
  { key: 'ssh', color: TONE_HEX.braise },
  { key: 'http', color: TONE_HEX.surveiller },
  { key: 'hub', color: TONE_HEX.encours },
]

/** Where an attempt of each kind is seen. */
export const SOURCE_OF: Record<AttackKind, AttackSource> = {
  ssh_password: 'ssh',
  ssh_invalid_user: 'ssh',
  ssh_preauth: 'ssh',
  http_scanner: 'http',
  http_errors: 'http',
  gate_refused: 'http',
  hub_sign_in: 'hub',
  tunnel_closed: 'hub',
}
