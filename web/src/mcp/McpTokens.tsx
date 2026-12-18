import { type FormEvent, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useCreateMcpToken, useMcpTokens, useRevokeMcpToken } from '../api/mcp'
import { CodeBlock } from '../components/CodeBlock'
import { DocsLink } from '../components/DocsLink'
import { Field, Outcome, Section } from '../components/FormParts'
import { ListSection } from '../components/ListSection'
import { useFormat } from '../lib/format'
import { BUTTON, FIELD, SECONDARY } from '../lib/styles'
import { useErrorText } from '../lib/useErrorText'
import { useNow } from '../lib/useNow'

/** The tokens AI clients read hinoko with over MCP: the account's own on its profile, with a form to make one; every account's on the sign-in page (`all`). */
export function McpTokens({ all }: { all?: boolean }) {
  const { t } = useTranslation()
  const format = useFormat()
  const now = useNow(30_000)
  const errorText = useErrorText()
  const { data: tokens, error } = useMcpTokens(all)
  const revoke = useRevokeMcpToken(all)
  const list = (
    <div className={all ? 'flex flex-col gap-4 px-5 py-4' : 'contents'}>
      {tokens?.length ? (
        <ul className="flex flex-col divide-y divide-line rounded-md border border-line">
          {tokens.map((token) => (
            <li key={token.id} className="flex flex-wrap items-center gap-x-4 gap-y-2 px-4 py-3">
              <div className="min-w-0 flex-1">
                <p className="truncate font-medium">{token.name}</p>
                <p className="mt-[2px] text-[11px] text-muted">
                  {t(all ? 'gate.tokens.createdBy' : 'gate.tokens.created', { when: format.ago(token.created_at, now), name: token.username })} ·{' '}
                  {token.last_used_at ? t('gate.tokens.lastUsed', { when: format.ago(token.last_used_at, now) }) : t('gate.tokens.neverUsed')}
                </p>
              </div>
              <button type="button" className={SECONDARY} disabled={revoke.isPending} onClick={() => revoke.mutate(token.id)}>
                {t('signIn.appTokens.revoke')}
              </button>
            </li>
          ))}
        </ul>
      ) : (
        <p className="text-muted">{error ? errorText(error) : t(tokens ? 'mcp.empty' : 'common.loading')}</p>
      )}
      <Outcome error={errorText(revoke.error)} />
    </div>
  )

  return all ? (
    <ListSection title={t('mcp.title')} hint={t('mcp.allHint')}>
      {list}
    </ListSection>
  ) : (
    <Section
      title={t('mcp.title')}
      hint={
        <>
          {t('mcp.hint')} <DocsLink section="mcp" />
        </>
      }
    >
      <CreateForm />
      {list}
    </Section>
  )
}

/** Makes a token, the password confirming it, and shows it once in Claude Code's command. */
function CreateForm() {
  const { t } = useTranslation()
  const errorText = useErrorText()
  const create = useCreateMcpToken()
  const [name, setName] = useState('')
  const [password, setPassword] = useState('')
  const secret = create.data?.secret

  const submit = (e: FormEvent) => {
    e.preventDefault()
    if (name.trim() && password)
      create.mutate(
        { name: name.trim(), password },
        {
          onSuccess: () => {
            setName('')
            setPassword('')
          },
        },
      )
  }

  return (
    <form onSubmit={submit} className="flex flex-col gap-3">
      <Field label={t('common.name')}>
        <input className={FIELD} value={name} maxLength={100} onChange={(e) => setName(e.target.value)} />
      </Field>
      <Field label={t('auth.password')}>
        <input className={FIELD} type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" />
      </Field>
      <Outcome error={errorText(create.error, { 403: t('profile.errors.wrongPassword') })} />
      {secret && (
        <>
          <p className="text-[12px] text-attention">{t('common.tokenOnce')}</p>
          <CodeBlock code={`claude mcp add --transport http hinoko ${location.origin}/mcp --header "Authorization: Bearer ${secret}"`} />
        </>
      )}
      <button type="submit" disabled={!name.trim() || !password || create.isPending} className={BUTTON}>
        {t('gate.tokens.create')}
      </button>
    </form>
  )
}
