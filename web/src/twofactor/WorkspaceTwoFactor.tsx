import { useTranslation } from 'react-i18next'
import { HttpError } from '../api/auth'
import { useMembers, useSettings, useUpdateSettings } from '../api/settings'
import { DocsLink } from '../components/DocsLink'
import { Outcome } from '../components/FormParts'
import { Empty, ListSection } from '../components/ListSection'
import { StatusPill } from '../components/StatusPill'
import { useApiError } from '../lib/apiError'
import { useErrorText } from '../lib/useErrorText'

/** Two-factor authentication across the workspace: whether every account must use it, and which accounts have it on. */
export function WorkspaceTwoFactor() {
  const { t } = useTranslation()
  const errorText = useApiError()
  const { data: members, error } = useMembers()

  return (
    <ListSection title={t('twoFactor.title')} hint={t('twoFactor.accounts.hint')}>
      <Requirement />
      {!members ? (
        <Empty>{error ? errorText(error) : t('common.loading')}</Empty>
      ) : (
        <ul className="flex flex-col divide-y divide-line">
          {members.map((m) => (
            <li key={m.id} className="flex flex-wrap items-center gap-x-4 gap-y-1 px-5 py-3">
              <span className="min-w-0 flex-1 truncate font-medium">{m.username}</span>
              <StatusPill tone={m.two_factor ? 'ok' : 'surveiller'} flame>
                {m.two_factor ? t('twoFactor.accounts.on') : t('twoFactor.accounts.off')}
              </StatusPill>
            </li>
          ))}
        </ul>
      )}
    </ListSection>
  )
}

/** Workspace setting: every account must have two-factor authentication. */
function Requirement() {
  const { t } = useTranslation()
  const errorText = useErrorText()
  const { data: settings, error } = useSettings()
  const update = useUpdateSettings()
  const needFirst = update.error instanceof HttpError && update.error.message === 'two_factor_needed_first'

  if (!settings) return <Empty>{error ? errorText(error) : t('common.loading')}</Empty>

  return (
    <div className="flex flex-col gap-2 border-b border-line px-5 py-4">
      <label className="flex items-start gap-2">
        <input
          type="checkbox"
          className="mt-[3px] accent-braise"
          checked={settings.require_two_factor}
          disabled={update.isPending}
          onChange={(e) => update.mutate({ require_two_factor: e.target.checked })}
        />
        <span>{t('twoFactor.require.label')}</span>
      </label>
      <p role="note" className="max-w-[64ch] pl-6 text-[12px] text-muted">
        {t('twoFactor.require.effect')} <DocsLink section="twoFactor" />
      </p>
      <Outcome error={needFirst ? t('twoFactor.require.needFirst') : errorText(update.error)} />
    </div>
  )
}
