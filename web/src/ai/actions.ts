import type { TFunction } from 'i18next'
import type { AiProposal } from '../api/types'

/** The name of a proposed action, with its target: "Restart shop-web-1". */
export const actionLabel = (p: Pick<AiProposal, 'action' | 'target'>, t: TFunction) =>
  t(`analysis.actions.kind.${p.action}`, { target: p.target, address: p.target })
