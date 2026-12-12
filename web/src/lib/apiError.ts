import { useTranslation } from 'react-i18next'
import { HttpError } from '../api/auth'
import type en from '../locales/en.json'

type ErrorCode = keyof typeof en.errors

const isCode = (code: string, codes: object): code is ErrorCode => Object.hasOwn(codes, code)

/** Turns a failed request into a sentence: the hub's error code translated, else a generic message. */
export function useApiError() {
  const { t, i18n } = useTranslation()
  return (error: unknown): string => {
    if (error instanceof HttpError && isCode(error.message, i18n.getResourceBundle('en', 'translation').errors)) {
      return t(`errors.${error.message}`, { detail: error.detail ?? '' })
    }
    return t('errors.generic', { message: error instanceof Error ? error.message : String(error) })
  }
}
