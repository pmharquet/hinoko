import { useTranslation } from 'react-i18next'
import { HttpError } from '../api/auth'
import { useErrorText } from '../lib/useErrorText'

/** The message for a failed request that checks a code (and maybe a password): the reason, else the usual by status. */
export function useCodeError() {
  const { t } = useTranslation()
  const errorText = useErrorText()
  return (error: Error | null, byStatus: Partial<Record<number, string>> = {}) => {
    if (error instanceof HttpError) {
      if (error.message === 'wrong code') return t('twoFactor.wrongCode')
      if (error.message === 'code already used') return t('twoFactor.codeUsed')
      if (error.message === 'too many wrong codes, try again later') return t('twoFactor.tooManyCodes')
      if (error.message === 'wrong password') return t('profile.errors.wrongPassword')
      if (error.status === 410) return t('twoFactor.signIn.expired')
    }
    return errorText(error, byStatus)
  }
}
