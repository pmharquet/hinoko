import { type FormEvent, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useAiTokens, usePresets, useSetAiToken } from '../api/workspaces'
import { DocsLink } from '../components/DocsLink'
import { Dropdown } from '../components/Dropdown'
import { Field, Outcome, Section } from '../components/FormParts'
import { useFormat } from '../lib/format'
import { BUTTON, FIELD, SECONDARY } from '../lib/styles'
import { useAiError } from './useAiError'

/** The signed-in account's subscription tokens for AI agents: written, never read back. */
export function TokensSection() {
  const { t } = useTranslation()
  const format = useFormat()
  const aiError = useAiError()
  const { data: tokens, error } = useAiTokens()
  const { data: presets } = usePresets()
  const set = useSetAiToken()
  // The variables of every preset's subscription tokens, and those already saved.
  const names = [...new Set([...(presets?.flatMap((p) => p.token_vars) ?? []), ...(tokens?.map((token) => token.name) ?? [])])]
  const [name, setName] = useState<string | null>(null)
  const [value, setValue] = useState('')
  const [done, setDone] = useState(false)
  const chosen = name ?? names[0]

  const submit = (e: FormEvent) => {
    e.preventDefault()
    if (!chosen || !value.trim()) return
    // Nothing of the token kept once saved.
    set.mutate(
      { name: chosen, value: value.trim() },
      {
        onSuccess: () => {
          setValue('')
          setDone(true)
          set.reset()
        },
      },
    )
  }

  return (
    <Section
      title={t('aiWorkspaces.tokens.title')}
      hint={
        <>
          {t('aiWorkspaces.tokens.hint')} <DocsLink section="aiCredentials" />
        </>
      }
    >
      {!tokens ? (
        <p className="text-muted">{error ? aiError(error) : t('common.loading')}</p>
      ) : tokens.length === 0 ? (
        <p className="text-muted">{t('aiWorkspaces.tokens.empty')}</p>
      ) : (
        <ul className="flex flex-col divide-y divide-line rounded-md border border-line">
          {tokens.map((token) => (
            <li key={token.name} className="flex flex-wrap items-center gap-x-4 gap-y-2 px-4 py-3">
              <code className="min-w-0 flex-1 truncate font-mono text-[12px]">{token.name}</code>
              <span className="text-[11px] text-muted">{t('aiWorkspaces.saved', { date: format.date(token.updated_at) })}</span>
              <button type="button" className={SECONDARY} disabled={set.isPending} onClick={() => set.mutate({ name: token.name, value: null })}>
                {t('common.remove')}
              </button>
            </li>
          ))}
        </ul>
      )}
      {names.length > 0 && (
        <form onSubmit={submit} className="flex flex-col gap-3">
          <div className="flex max-w-[360px] flex-col gap-1">
            <span className="text-[11px] text-muted">{t('aiWorkspaces.tokens.variable')}</span>
            <Dropdown label={t('aiWorkspaces.tokens.variable')} value={chosen} onChange={setName} options={names.map((n) => ({ value: n, label: n }))} />
          </div>
          <Field label={t('aiWorkspaces.kind.token')}>
            <input
              className={`${FIELD} font-mono`}
              type="password"
              value={value}
              onChange={(e) => {
                setValue(e.target.value)
                setDone(false)
                set.reset()
              }}
              autoComplete="off"
              spellCheck={false}
            />
          </Field>
          <Outcome
            error={aiError(set.error, { too_many_tokens: t('aiWorkspaces.tokens.tooMany') })}
            success={done ? t('profile.saved') : null}
          />
          <button type="submit" className={BUTTON} disabled={!value.trim() || set.isPending}>
            {t('common.save')}
          </button>
        </form>
      )}
    </Section>
  )
}
