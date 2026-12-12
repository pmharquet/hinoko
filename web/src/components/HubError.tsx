import { useTranslation } from 'react-i18next'
import { TONE_HEX } from '../lib/tones'
import { PixelFlame } from './PixelFlame'

/** Shown instead of any data when the hub cannot be reached. */
export function HubError({ onRetry, retrying }: { onRetry: () => void; retrying: boolean }) {
  const { t } = useTranslation()
  return (
    <div role="alert" className="mx-auto flex max-w-[440px] flex-col items-center gap-4 px-4 py-16 text-center">
      <PixelFlame color={TONE_HEX.panne} scale={4} />
      <h1 className="text-[20px] font-semibold">{t('status.hubUnreachable')}</h1>
      <p className="text-balance text-muted">{t('hubError.body')}</p>
      <button
        type="button"
        onClick={onRetry}
        disabled={retrying}
        className="cursor-pointer rounded-lg bg-braise px-[18px] py-[10px] text-[13px] font-semibold text-[#1a0d05] disabled:cursor-default disabled:opacity-60"
      >
        {retrying ? t('common.retrying') : t('common.retry')}
      </button>
    </div>
  )
}
