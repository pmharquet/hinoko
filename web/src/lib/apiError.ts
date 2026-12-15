import { createElement, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import type en from '../locales/en.json'
import { failure } from './failure'

type ErrorCode = keyof typeof en.errors

/** A message, with the raw words of the hub (or of Docker, git, the browser) on hover when it doesn't say them already. */
function withDetails(text: string, details: string | undefined): ReactNode {
  return details && !text.includes(details) ? createElement('span', { title: details }, text) : text
}

/** Turns a failed request into a sentence: the hub's error code translated, else a generic one, the raw words on hover. */
export function useApiError() {
  const { t, i18n } = useTranslation()
  return (error: unknown): ReactNode => {
    const { code, detail, details } = failure(error, i18n.getResourceBundle('en', 'translation').errors)
    return withDetails(t(`errors.${code as ErrorCode}`, { detail }), details)
  }
}
