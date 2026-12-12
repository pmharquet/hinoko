import { useTranslation } from 'react-i18next'
import { HttpError } from '../api/auth'
import { useUpdateSettings } from '../api/settings'
import type { Settings } from '../api/types'
import { Outcome, Section } from '../components/FormParts'
import { useErrorText } from '../lib/useErrorText'

/** Workspace setting: every account must have two-factor authentication. */
export function RequirementSection({ settings }: { settings: Settings }) {
  const { t } = useTranslation()
  const errorText = useErrorText()
  const update = useUpdateSettings()
  const needFirst = update.error instanceof HttpError && update.error.message === 'two_factor_needed_first'

  return (
    <Section title={t('twoFactor.require.title')} hint={t('twoFactor.require.hint')}>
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
      <p role="note" className="max-w-[64ch] text-[12px] text-muted">
        {t('twoFactor.require.effect')}
      </p>
      <Outcome error={needFirst ? t('twoFactor.require.needFirst') : errorText(update.error)} />
    </Section>
  )
}
