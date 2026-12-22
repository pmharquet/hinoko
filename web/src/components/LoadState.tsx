import type { UseQueryResult } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { useApiError } from '../lib/apiError'
import { SECONDARY } from '../lib/styles'

/**
 * Stands in for data on a part of a page while there is none: it loads, or its request failed, with a way to ask again.
 * A whole page without its data shows `HubError`.
 */
export function LoadState({ query, className = '' }: { query: Pick<UseQueryResult, 'isError' | 'error' | 'refetch'>; className?: string }) {
  const { t } = useTranslation()
  const errorText = useApiError()
  if (!query.isError) return <p className={`text-muted ${className}`}>{t('common.loading')}</p>
  return (
    <div role="alert" className={`flex flex-wrap items-center gap-x-4 gap-y-2 ${className}`}>
      <p className="text-panne">{errorText(query.error)}</p>
      <button type="button" className={SECONDARY} onClick={() => void query.refetch()}>
        {t('common.retry')}
      </button>
    </div>
  )
}
