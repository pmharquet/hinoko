import { useTranslation } from 'react-i18next'
import { HttpError } from '../api/auth'

/** The message for a failed request: by HTTP status, else a generic one with the hub's message. */
export function useErrorText() {
  const { t } = useTranslation()
  return (error: Error | null, byStatus: Partial<Record<number, string>> = {}) => {
    if (!error) return null
    const status = error instanceof HttpError ? error.status : 0
    if (status === 429) return t(error.message === 'busy' ? 'errors.busy' : 'profile.errors.tooMany')
    return byStatus[status] ?? t('errors.generic', { message: error.message })
  }
}
