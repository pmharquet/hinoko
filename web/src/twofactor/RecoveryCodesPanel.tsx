import { useTranslation } from 'react-i18next'
import { CodeBlock } from '../components/CodeBlock'
import { BUTTON } from '../lib/styles'

/** The recovery codes, shown once: to copy or download before going on. */
export function RecoveryCodesPanel({ codes, onDone, pending }: { codes: string[]; onDone: () => void; pending?: boolean }) {
  const { t } = useTranslation()
  return (
    <div className="flex flex-col gap-3">
      <div>
        <h3 className="font-medium">{t('twoFactor.recoveryCodes.title')}</h3>
        <p className="mt-1 text-[12px] text-muted">{t('twoFactor.recoveryCodes.hint')}</p>
      </div>
      <CodeBlock code={codes.join('\n')} label={t('twoFactor.recoveryCodes.label')} download="hinoko-recovery-codes.txt" />
      <button type="button" className={BUTTON} disabled={pending} onClick={onDone}>
        {t('twoFactor.recoveryCodes.done')}
      </button>
    </div>
  )
}
