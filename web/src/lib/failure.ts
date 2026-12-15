/** A failed request, as the UI tells it: the key of its message under `errors`, and the raw words for the details. */
export interface Failure {
  /** Under `errors` in the message files. */
  code: string
  /** What the hub added, e.g. Docker's own message, for `{{detail}}`. */
  detail: string
  /** The words of the hub, Docker or the browser, shown apart from the sentence (a `title`), if any. */
  details?: string
}

/**
 * What to say about a failed request. `codes`: the error codes the UI has a
 * message for (`errors` in en.json). A code it knows gets its message, with
 * the hub's `detail` for the details; anything else gets the generic message,
 * with the error's own words for the details.
 */
export function failure(error: unknown, codes: object): Failure {
  const answered = error instanceof Error && typeof (error as { status?: unknown }).status === 'number'
  const detail = answered ? ((error as { detail?: string }).detail ?? '') : ''
  if (answered && error.message !== 'generic' && Object.hasOwn(codes, error.message)) {
    return { code: error.message, detail, details: detail || undefined }
  }
  const words = error instanceof Error ? error.message : String(error)
  return { code: 'generic', detail: '', details: words || undefined }
}
