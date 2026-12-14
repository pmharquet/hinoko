import type { ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { HttpError } from '../api/auth'
import { useApiError } from './apiError'

/** The message for a failed request: by HTTP status, else as `useApiError` tells it. */
export function useErrorText() {
  const { t } = useTranslation()
  const apiError = useApiError()
  return (error: Error | null, byStatus: Partial<Record<number, string>> = {}): ReactNode => {
    if (!error) return null
    const status = error instanceof HttpError ? error.status : 0
    if (status === 429) return t(error.message === 'busy' ? 'errors.busy' : 'profile.errors.tooMany')
    return byStatus[status] ?? apiError(error)
  }
}
