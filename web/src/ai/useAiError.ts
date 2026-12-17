import type { ReactNode } from 'react'
import { HttpError } from '../api/auth'
import { useErrorText } from '../lib/useErrorText'

/**
 * The message of a failed request of AI workspaces. `codes`: messages for the
 * hub's codes that mean something else here than elsewhere (`invalid_name`).
 */
export function useAiError() {
  const errorText = useErrorText()
  return (error: Error | null, codes: Partial<Record<string, string>> = {}): ReactNode =>
    (error instanceof HttpError && codes[error.message]) || errorText(error)
}
