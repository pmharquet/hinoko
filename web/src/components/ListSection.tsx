import type { ReactNode } from 'react'
import { Panel } from './Panel'

/** A panel titled in its header, above rows that run edge to edge. `action` sits on the header's right. */
export function ListSection({ title, hint, action, children }: { title: string; hint: ReactNode; action?: ReactNode; children: ReactNode }) {
  return (
    <Panel>
      <div className="flex flex-wrap items-start gap-x-4 gap-y-2 border-b border-line px-5 py-4">
        <div className="min-w-0 flex-1">
          <h2 className="text-[14px] font-medium">{title}</h2>
          <p className="mt-1 text-[12px] text-muted">{hint}</p>
        </div>
        {action}
      </div>
      {children}
    </Panel>
  )
}

/** What a list section shows in place of its rows: loading, an error or nothing yet. */
export function Empty({ children }: { children: ReactNode }) {
  return <p className="px-5 py-4 text-muted">{children}</p>
}
