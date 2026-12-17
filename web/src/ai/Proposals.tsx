import { useState } from 'react'
import { Trans, useTranslation } from 'react-i18next'
import { useApplyAction } from '../api/ai'
import type { AiActionRun, AiProposal } from '../api/types'
import { Dialog } from '../components/Dialog'
import { useFormat } from '../lib/format'
import { CONFIRM, DANGER, SECONDARY } from '../lib/styles'
import { useErrorText } from '../lib/useErrorText'
import { useNow } from '../lib/useNow'
import { actionLabel } from './actions'

/** What the alert's analyses may act on: whether it still runs, and what was applied. */
export interface ActionScope {
  resolved: boolean
  applied: AiActionRun[]
}

/** The actions an analysis proposes: each applied with a click, once, after a confirmation, while the alert is open. */
export function Proposals({ id, proposals, scope, queryKey }: { id: string; proposals: AiProposal[]; scope: ActionScope; queryKey: readonly unknown[] }) {
  return (
    <ul className="flex flex-col gap-2">
      {proposals.map((p, i) => (
        <Proposal key={i} id={id} index={i} proposal={p} scope={scope} queryKey={queryKey} />
      ))}
    </ul>
  )
}

function Proposal({ id, index, proposal: p, scope, queryKey }: { id: string; index: number; proposal: AiProposal; scope: ActionScope; queryKey: readonly unknown[] }) {
  const { t } = useTranslation()
  const format = useFormat()
  const now = useNow(30_000)
  const [confirming, setConfirming] = useState(false)
  const run = scope.applied.find((r) => r.analysis_id === id && r.index === index)
  const label = actionLabel(p, t)
  return (
    <li className="flex flex-wrap items-start gap-x-3 gap-y-1">
      <div className="flex min-w-0 flex-1 flex-col gap-0.5">
        <span className="font-medium break-all">{label}</span>
        {p.why && <span className="whitespace-pre-wrap text-muted">{p.why}</span>}
        {run && <span className="text-[11px] text-muted">{[t(`analysis.actions.outcome.${run.outcome}`), run.applied_by, format.ago(run.applied_at, now)].filter(Boolean).join(' · ')}</span>}
        {!run && scope.resolved && <span className="text-[11px] text-muted">{t('errors.ai_action_expired')}</span>}
      </div>
      {!run && !scope.resolved && (
        <button type="button" className={SECONDARY} onClick={() => setConfirming(true)}>
          {t('analysis.actions.apply')}
        </button>
      )}
      {confirming && <Confirm id={id} index={index} proposal={p} label={label} queryKey={queryKey} onClose={() => setConfirming(false)} />}
    </li>
  )
}

/** The usual confirmation: what will happen, and whether it can be undone. */
function Confirm({ id, index, proposal: p, label, queryKey, onClose }: { id: string; index: number; proposal: AiProposal; label: string; queryKey: readonly unknown[]; onClose: () => void }) {
  const { t } = useTranslation()
  const errorText = useErrorText()
  const apply = useApplyAction(id, index, queryKey)
  const danger = p.action === 'prune_images' || p.action === 'ban_address'
  return (
    <Dialog
      title={t('analysis.actions.confirm', { action: label })}
      onClose={onClose}
      className="max-w-[480px]"
      footer={
        <>
          <button type="button" className={SECONDARY} onClick={onClose}>
            {t('common.cancel')}
          </button>
          <button type="button" className={danger ? DANGER : CONFIRM} disabled={apply.isPending} onClick={() => apply.mutate(undefined, { onSuccess: onClose })}>
            {t('analysis.actions.apply')}
          </button>
        </>
      }
    >
      <p>
        <Trans i18nKey={`analysis.actions.body.${p.action}`} values={{ target: p.target, name: p.target }} components={{ b: <b className="break-all" /> }} />
      </p>
      {apply.isError && (
        <p role="alert" className="mt-3 text-panne">
          {errorText(apply.error)}
        </p>
      )}
    </Dialog>
  )
}
