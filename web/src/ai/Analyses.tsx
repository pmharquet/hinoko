import { ThumbsDown, ThumbsUp } from 'lucide-react'
import { type ReactNode, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { contextAnchor } from '../alerts/kinds'
import { budgetReached, useAiSettings, useAnalyze, useFeedback, useSent } from '../api/ai'
import type { AiAnalysis, AiEvidence, AiFeedback } from '../api/types'
import { Outcome } from '../components/FormParts'
import { useFormat } from '../lib/format'
import { ICON_BUTTON, SECONDARY } from '../lib/styles'
import { useErrorText } from '../lib/useErrorText'
import { useNow } from '../lib/useNow'
import { type ActionScope, Proposals } from './Proposals'

const LIST = 'ml-4 flex list-outside flex-col gap-1'

/**
 * The analyses of an alert or a failed deployment (`path`, its API path), newest first, and the button that starts one.
 * `linked`: evidence links to the context shown on the page. `scope`: an alert's, whose proposed actions can be applied.
 */
export function Analyses({
  path,
  queryKey,
  analyses,
  projectId,
  linked,
  scope,
}: {
  path: string
  queryKey: readonly unknown[]
  analyses: AiAnalysis[] | undefined
  projectId: string | null
  linked?: boolean
  scope?: ActionScope
}) {
  const { t, i18n } = useTranslation()
  const errorText = useErrorText()
  const { data: ai } = useAiSettings()
  const analyze = useAnalyze(path, queryKey)
  const excluded = !!projectId && !!ai?.excluded_projects.includes(projectId)
  const busy = analyze.isPending || !!analyses?.some((a) => a.status === 'running')
  if (!ai?.enabled && !analyses?.length) return null
  return (
    <section className="flex flex-col gap-3">
      <div className="flex flex-wrap items-center gap-3">
        <h3 className="text-[12px] text-muted uppercase">{t('settings.ai.title')}</h3>
        {ai?.enabled && !excluded && (
          <button type="button" className={SECONDARY} disabled={busy} onClick={() => analyze.mutate(i18n.resolvedLanguage ?? 'en')}>
            {busy ? t('analysis.running') : t('analysis.analyze')}
          </button>
        )}
        {excluded && <span className="text-[12px] text-muted">{t('errors.ai_excluded')}</span>}
        {ai?.enabled && !excluded && budgetReached(ai) && <span className="text-[12px] text-attention">{t('analysis.budget')}</span>}
      </div>
      <Outcome error={errorText(analyze.error)} />
      {analyses?.map((a) => (
        <Analysis key={a.id} analysis={a} queryKey={queryKey} linked={linked} scope={scope} />
      ))}
    </section>
  )
}

function Analysis({ analysis: a, queryKey, linked, scope }: { analysis: AiAnalysis; queryKey: readonly unknown[]; linked?: boolean; scope?: ActionScope }) {
  const { t } = useTranslation()
  const format = useFormat()
  const now = useNow(30_000)
  const f = a.findings
  const by = [a.automatic ? t('settings.ai.auto') : a.requested_by, format.ago(a.created_at, now), a.model, !!a.tokens && t('analysis.tokens', { count: a.tokens })]
  return (
    <article className="flex flex-col gap-3 rounded-md border border-line px-4 py-3">
      <p className="text-[11px] text-muted">{by.filter(Boolean).join(' · ')}</p>
      {a.status === 'running' && <p className="text-muted">{t('analysis.running')}</p>}
      {a.status === 'failed' && (
        <p className="text-panne" title={a.error ?? undefined}>
          {t('analysis.failed')}
        </p>
      )}
      {f && !f.relevant && <p>{t('analysis.noCause')}</p>}
      {f?.cause && (
        <div className="flex flex-col gap-1">
          <p className="whitespace-pre-wrap">{f.cause}</p>
          {f.confidence && <p className="text-[11px] text-muted">{t(`analysis.confidence.${f.confidence}`)}</p>}
        </div>
      )}
      {!!f?.evidence.length && (
        <Block title={t('analysis.evidence')}>
          <ul className={LIST}>
            {f.evidence.map((e) => (
              <Evidence key={contextAnchor(e.part, e.index, e.line)} evidence={e} linked={linked} />
            ))}
          </ul>
        </Block>
      )}
      {!!f?.next_steps.length && (
        <Block title={t('analysis.steps')}>
          <ol className={`${LIST} list-decimal`}>
            {f.next_steps.map((s, i) => (
              <li key={i} className="whitespace-pre-wrap">
                {s}
              </li>
            ))}
          </ol>
        </Block>
      )}
      {scope && !!f?.actions.length && (
        <Block title={t('analysis.actions.title')}>
          <Proposals id={a.id} proposals={f.actions} scope={scope} queryKey={queryKey} />
        </Block>
      )}
      {!!f?.unchecked.length && (
        <Block title={t('serverSecurity.status.not_checked')}>
          <ul className={`${LIST} list-disc`}>
            {f.unchecked.map((s, i) => (
              <li key={i}>{s}</li>
            ))}
          </ul>
        </Block>
      )}
      {a.status !== 'running' && <Footer analysis={a} queryKey={queryKey} />}
    </article>
  )
}

/** A titled part of an analysis or of an alert's context. */
export function Block({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="flex flex-col gap-2">
      <h3 className="text-[12px] text-muted uppercase">{title}</h3>
      {children}
    </section>
  )
}

function Evidence({ evidence: e, linked }: { evidence: AiEvidence; linked?: boolean }) {
  const quote = <code className="font-mono text-[11.5px] break-all">{e.quote}</code>
  return (
    <li className="list-disc">
      {linked ? (
        <a href={`#${contextAnchor(e.part, e.index, e.line)}`} className="hover:text-braise">
          {quote}
        </a>
      ) : (
        quote
      )}
      {e.note && <span className="text-muted"> — {e.note}</span>}
    </li>
  )
}

/** The thumbs, and what was sent. */
function Footer({ analysis: a, queryKey }: { analysis: AiAnalysis; queryKey: readonly unknown[] }) {
  const { t } = useTranslation()
  const errorText = useErrorText()
  const [open, setOpen] = useState(false)
  const sent = useSent(a.id, open)
  const feedback = useFeedback(a.id, queryKey)
  const thumb = (value: AiFeedback, Icon: typeof ThumbsUp) => (
    <button
      type="button"
      className={`${ICON_BUTTON} aria-pressed:border-braise aria-pressed:text-braise`}
      aria-pressed={a.feedback === value}
      aria-label={t(`analysis.${value}`)}
      title={t(`analysis.${value}`)}
      disabled={feedback.isPending}
      onClick={() => feedback.mutate(a.feedback === value ? null : value)}
    >
      <Icon className="size-[13px]" aria-hidden />
    </button>
  )
  return (
    <div className="flex items-center gap-2">
      {a.status === 'done' && thumb('up', ThumbsUp)}
      {a.status === 'done' && thumb('down', ThumbsDown)}
      <details className="min-w-0 flex-1" onToggle={(e) => setOpen(e.currentTarget.open)}>
        <summary className="cursor-pointer text-[12px] text-muted hover:text-fg">{t('analysis.sent')}</summary>
        {sent.data ? (
          <pre className="mt-2 max-h-[420px] overflow-auto rounded-md border border-line bg-bg px-3 py-2 font-mono text-[11.5px] whitespace-pre-wrap text-fg">{`${sent.data.system}\n\n${sent.data.user}`}</pre>
        ) : (
          <p className="mt-2 text-[12px] text-muted">{sent.error ? errorText(sent.error) : t('common.loading')}</p>
        )}
      </details>
    </div>
  )
}
