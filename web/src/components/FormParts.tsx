import type { ReactNode } from 'react'
import { Panel } from './Panel'

/** Form building blocks shared by the profile and settings pages. */

export function Section({ title, hint, danger, children }: { title: string; hint?: ReactNode; danger?: boolean; children: ReactNode }) {
  return (
    <Panel className={`flex max-w-[720px] flex-col gap-4 px-5 py-5 ${danger ? 'border-panne/40' : ''}`}>
      <div>
        <h2 className={`text-[14px] font-medium ${danger ? 'text-panne' : ''}`}>{title}</h2>
        {hint && <p className="mt-1 text-[12px] text-muted">{hint}</p>}
      </div>
      {children}
    </Panel>
  )
}

export function Field({ label, children, note }: { label: string; children: ReactNode; note?: ReactNode }) {
  return (
    <label className="flex max-w-[360px] flex-col gap-1">
      <span className="text-[11px] text-muted">{label}</span>
      {children}
      {note}
    </label>
  )
}

export const Note = ({ children }: { children: ReactNode }) => <span className="text-[11px] text-attention">{children}</span>

/** Result of the last submission: an error, or a confirmation. */
export function Outcome({ error, success }: { error?: string | null; success?: string | null }) {
  if (error)
    return (
      <p role="alert" className="text-[12px] text-panne">
        {error}
      </p>
    )
  if (success)
    return (
      <p role="status" className="text-[12px] text-ok">
        {success}
      </p>
    )
  return null
}
