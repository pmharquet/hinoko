import { useTranslation } from 'react-i18next'
import { useMembers, useSettings } from '../api/settings'
import { Panel } from '../components/Panel'
import { StatusPill } from '../components/StatusPill'
import { useApiError } from '../lib/apiError'

/** The security page's view of two-factor authentication: which accounts have it on. */
export function SecurityTwoFactor() {
  const { t } = useTranslation()
  const errorText = useApiError()
  const { data: members, error } = useMembers()
  const { data: settings } = useSettings()

  return (
    <Panel>
      <div className="border-b border-line px-5 py-4">
        <h2 className="text-[14px] font-medium">{t('twoFactor.title')}</h2>
        <p className="mt-1 text-[12px] text-muted">{t('twoFactor.security.hint')}</p>
        {settings && (
          <p className="mt-1 text-[12px] text-muted">{settings.require_two_factor ? t('twoFactor.security.required') : t('twoFactor.security.optional')}</p>
        )}
      </div>
      {!members ? (
        <p className="px-5 py-4 text-muted">{error ? errorText(error) : t('common.loading')}</p>
      ) : (
        <ul className="flex flex-col divide-y divide-line">
          {members.map((m) => (
            <li key={m.id} className="flex flex-wrap items-center gap-x-4 gap-y-1 px-5 py-3">
              <span className="min-w-0 flex-1 truncate font-medium">{m.username}</span>
              <StatusPill tone={m.two_factor ? 'ok' : 'surveiller'} flame>
                {m.two_factor ? t('twoFactor.security.on') : t('twoFactor.security.off')}
              </StatusPill>
            </li>
          ))}
        </ul>
      )}
    </Panel>
  )
}
