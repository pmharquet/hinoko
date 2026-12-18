import { type FormEvent, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { budgetReached, useAiSettings, useTestAi, useUpdateAiSettings } from '../api/ai'
import { useProjects } from '../api/projects'
import type { AiSettings, AiSettingsUpdate, AlertSeverity } from '../api/types'
import { Labeled, TestFailure } from '../alerts/AlertSettings'
import { DocsLink } from '../components/DocsLink'
import { Dropdown } from '../components/Dropdown'
import { Field, Note, Outcome, Section } from '../components/FormParts'
import { LOCALES, LOCALE_NAMES, type Locale } from '../i18n'
import { useFormat } from '../lib/format'
import { inRange } from '../lib/range'
import { BUTTON, CHIP, FIELD, SECONDARY } from '../lib/styles'
import { useErrorText } from '../lib/useErrorText'

/** The limits and their bounds, as the hub checks them. */
const LIMITS = {
  daily_tokens: { min: 1_000, max: 100_000_000 },
  monthly_tokens: { min: 1_000, max: 1_000_000_000 },
  max_input_tokens: { min: 1_000, max: 1_000_000 },
  max_output_tokens: { min: 100, max: 100_000 },
}
type Limit = keyof typeof LIMITS
const LIMIT_KEYS = Object.keys(LIMITS) as Limit[]
const LABELS = { daily_tokens: 'day', monthly_tokens: 'month', max_input_tokens: 'input', max_output_tokens: 'output' } as const

/** The provider and limits of the AI analysis. */
export function AiSection() {
  const { t } = useTranslation()
  const errorText = useErrorText()
  const { data, error } = useAiSettings()
  return (
    <Section
      title={t('settings.ai.title')}
      hint={
        <>
          {t('settings.ai.hint')} <DocsLink section="aiAnalysis" />
        </>
      }
    >
      {data ? <AiForm saved={data} /> : <p className="text-muted">{error ? errorText(error) : t('common.loading')}</p>}
    </Section>
  )
}

function AiForm({ saved }: { saved: AiSettings }) {
  const { t } = useTranslation()
  const format = useFormat()
  const errorText = useErrorText()
  const update = useUpdateAiSettings()
  const test = useTestAi()
  const [enabled, setEnabled] = useState(saved.enabled)
  const [url, setUrl] = useState(saved.base_url ?? '')
  const [model, setModel] = useState(saved.model ?? '')
  // Blank keeps the saved key: it is never sent back.
  const [key, setKey] = useState('')
  const [auto, setAuto] = useState<AlertSeverity | 'off'>(saved.auto_min_severity ?? 'off')
  const [language, setLanguage] = useState(saved.language)
  const [pseudonymize, setPseudonymize] = useState(saved.pseudonymize_ips)
  const [excluded, setExcluded] = useState(saved.excluded_projects)
  const { data: projects = [] } = useProjects()
  const [limits, setLimits] = useState(() => Object.fromEntries(LIMIT_KEYS.map((k) => [k, String(saved[k])])) as Record<Limit, string>)
  const set =
    <V,>(setter: (value: V) => void) =>
    (value: V) => {
      setter(value)
      update.reset()
      test.reset()
    }

  const next: AiSettingsUpdate = {
    enabled,
    base_url: url.trim() || null,
    model: model.trim() || null,
    auto_min_severity: auto === 'off' ? null : auto,
    language,
    pseudonymize_ips: pseudonymize,
    ...Object.fromEntries(LIMIT_KEYS.map((k) => [k, Number(limits[k])])),
  }
  const valid = LIMIT_KEYS.every((k) => inRange(limits[k], LIMITS[k])) && !(enabled && (!next.base_url || !next.model))
  const excludedChanged = excluded.length !== saved.excluded_projects.length || excluded.some((id) => !saved.excluded_projects.includes(id))
  const changed = !!key.trim() || excludedChanged || Object.entries(next).some(([k, v]) => v !== saved[k as keyof AiSettings])
  const over = budgetReached(saved)

  const submit = (e: FormEvent) => {
    e.preventDefault()
    if (valid && changed)
      update.mutate({ ...next, ...(key.trim() && { api_key: key.trim() }), ...(excludedChanged && { excluded_projects: excluded }) }, { onSuccess: () => setKey('') })
  }

  return (
    <form onSubmit={submit} className="flex flex-col gap-3">
      <label className="flex items-center gap-2">
        <input
          type="checkbox"
          className="accent-braise"
          checked={enabled}
          disabled={!enabled && (!url.trim() || !model.trim())}
          onChange={(e) => set(setEnabled)(e.target.checked)}
        />
        {t('security.hardening.on')}
      </label>
      <Field label={t('settings.ai.url')}>
        <input
          className={FIELD}
          inputMode="url"
          value={url}
          onChange={(e) => set(setUrl)(e.target.value)}
          placeholder="https://api.openai.com/v1"
          autoComplete="off"
          spellCheck={false}
        />
      </Field>
      <Field label={t('settings.ai.model')}>
        <input className={FIELD} value={model} onChange={(e) => set(setModel)(e.target.value)} autoComplete="off" spellCheck={false} />
      </Field>
      <Field label={t('settings.ai.key')}>
        <input
          className={FIELD}
          type="password"
          value={key}
          onChange={(e) => set(setKey)(e.target.value)}
          placeholder={saved.has_api_key ? '••••••••' : undefined}
          autoComplete="off"
          spellCheck={false}
        />
      </Field>
      <div className="flex flex-wrap gap-3">
        <Labeled label={t('settings.ai.auto')}>
          <Dropdown<AlertSeverity | 'off'>
            label={t('settings.ai.auto')}
            value={auto}
            onChange={set(setAuto)}
            options={[
              { value: 'off', label: t('settings.alerts.off') },
              ...(['info', 'warning', 'critical'] as const).map((s) => ({ value: s, label: t(`settings.channels.min.${s}`) })),
            ]}
          />
        </Labeled>
        <Labeled label={t('language.label')}>
          <Dropdown<Locale>
            label={t('language.label')}
            value={language as Locale}
            onChange={set(setLanguage)}
            options={LOCALES.map((l) => ({ value: l, label: LOCALE_NAMES[l] }))}
          />
        </Labeled>
      </div>
      <div className="flex flex-wrap gap-x-6 gap-y-3">
        {LIMIT_KEYS.map((k) => (
          <Field
            key={k}
            label={t(`settings.ai.${LABELS[k]}`)}
            note={!inRange(limits[k], LIMITS[k]) && <Note>{t('settings.alerts.range', LIMITS[k])}</Note>}
          >
            <input
              className={`${FIELD} w-36`}
              type="number"
              inputMode="numeric"
              step={1}
              {...LIMITS[k]}
              value={limits[k]}
              onChange={(e) => set(setLimits)({ ...limits, [k]: e.target.value })}
              required
            />
          </Field>
        ))}
      </div>
      <label className="flex items-center gap-2">
        <input type="checkbox" className="accent-braise" checked={pseudonymize} onChange={(e) => set(setPseudonymize)(e.target.checked)} />
        {t('settings.ai.pseudonymize')}
      </label>
      {!!projects.length && (
        <div className="flex flex-col gap-1">
          <span className="text-[11px] text-muted">{t('settings.ai.excluded')}</span>
          <div className="flex flex-wrap gap-2">
            {projects.map((p) => (
              <button
                key={p.id}
                type="button"
                className={CHIP}
                aria-pressed={excluded.includes(p.id)}
                onClick={() => set(setExcluded)(excluded.includes(p.id) ? excluded.filter((id) => id !== p.id) : [...excluded, p.id])}
              >
                {p.name}
              </button>
            ))}
          </div>
        </div>
      )}
      <p className={`text-[12px] ${over ? 'text-attention' : 'text-muted'}`}>
        {t('settings.ai.used', { today: format.integer(saved.used_today), month: format.integer(saved.used_this_month) })}
      </p>
      {over && <p className="text-[12px] text-attention">{t('analysis.budget')}</p>}
      <Outcome
        error={errorText(update.error)}
        success={
          update.isSuccess && !changed
            ? t('profile.saved')
            : test.data && t('settings.ai.tested', { model: test.data.model, seconds: format.oneDecimal(test.data.millis / 1000) })
        }
      />
      <TestFailure error={test.error} text={t('settings.ai.testFailed')} />
      <div className="flex gap-3">
        <button type="submit" disabled={!valid || !changed || update.isPending} className={BUTTON}>
          {t('common.save')}
        </button>
        <button type="button" className={SECONDARY} disabled={!saved.enabled || changed || test.isPending} onClick={() => {
            update.reset()
            test.mutate()
          }}>
          {test.isPending ? t('settings.channels.testing') : t('settings.channels.test')}
        </button>
      </div>
    </form>
  )
}
