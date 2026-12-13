import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useQueryClient } from '@tanstack/react-query'
import { useTwoFactorStatus } from '../api/twofactor'
import { Section } from '../components/FormParts'
import { useFormat } from '../lib/format'
import { BUTTON, SECONDARY } from '../lib/styles'
import { useErrorText } from '../lib/useErrorText'
import { ActionDialog } from './ActionDialog'
import { RecoveryCodesPanel } from './RecoveryCodesPanel'
import { SetupPanel } from './SetupPanel'

/** What the profile page shows of two-factor authentication: set it up, turn it off, new recovery codes. */
export function TwoFactorSection() {
  const { t } = useTranslation()
  const format = useFormat()
  const errorText = useErrorText()
  const queryClient = useQueryClient()
  const { data: status, error } = useTwoFactorStatus()
  const [view, setView] = useState<{ kind: 'idle' } | { kind: 'setup' } | { kind: 'codes'; codes: string[] }>({ kind: 'idle' })
  const [action, setAction] = useState<'disable' | 'regenerate' | null>(null)

  return (
    <Section title={t('twoFactor.title')} hint={t('twoFactor.hint')}>
      {!status ? (
        <p className="text-muted">{error ? errorText(error) : t('common.loading')}</p>
      ) : view.kind === 'setup' ? (
        <SetupPanel
          base="/api/me/2fa"
          onEnabled={(codes) => setView({ kind: 'codes', codes })}
          onCancel={() => {
            queryClient.removeQueries({ queryKey: ['2fa', 'setup'] })
            setView({ kind: 'idle' })
          }}
        />
      ) : view.kind === 'codes' ? (
        <RecoveryCodesPanel codes={view.codes} onDone={() => setView({ kind: 'idle' })} />
      ) : status.enabled ? (
        <>
          <p>
            {status.enabled_at && t('twoFactor.on', { date: format.date(status.enabled_at) })}
            <span className={`ml-2 text-[12px] ${status.recovery_codes_left <= 2 ? 'text-attention' : 'text-muted'}`}>
              {t('twoFactor.recoveryLeft', { count: status.recovery_codes_left })}
            </span>
          </p>
          {status.required && (
            <p role="note" className="max-w-[64ch] text-[12px] text-muted">
              {t('twoFactor.requiredNote')}
            </p>
          )}
          <div className="flex flex-wrap gap-2">
            <button type="button" className={SECONDARY} onClick={() => setAction('regenerate')}>
              {t('twoFactor.newCodes')}
            </button>
            {!status.required && (
              <button type="button" className={SECONDARY} onClick={() => setAction('disable')}>
                {t('twoFactor.turnOff')}
              </button>
            )}
          </div>
        </>
      ) : (
        <>
          <p className="text-muted">{t('twoFactor.off')}</p>
          <button type="button" className={BUTTON} onClick={() => setView({ kind: 'setup' })}>
            {t('twoFactor.start')}
          </button>
        </>
      )}
      {action && <ActionDialog action={action} onClose={() => setAction(null)} />}
    </Section>
  )
}
