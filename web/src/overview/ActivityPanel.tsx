import { Box, Check, Database, Ellipsis } from 'lucide-react'
import { type ActivityKind, demoActivity } from '../api/demo'
import { Panel } from '../components/Panel'

const ICONS: Record<ActivityKind, { icon: typeof Check; className: string }> = {
  deploy: { icon: Check, className: 'text-ok' },
  backup: { icon: Database, className: 'text-braise' },
  restart: { icon: Box, className: 'text-muted' },
}

export function ActivityPanel() {
  return (
    <Panel className="flex flex-col gap-5 px-5 py-5">
      <div className="flex items-center justify-between">
        <h2 className="text-[14px] font-medium">Activité récente</h2>
        <Ellipsis className="size-4 text-muted" />
      </div>
      <ul className="flex flex-col gap-5">
        {demoActivity.map((a) => {
          const { icon: Icon, className } = ICONS[a.kind]
          return (
            <li key={a.title} className="flex gap-3">
              <Icon className={`mt-[2px] size-[14px] shrink-0 ${className}`} strokeWidth={1.75} />
              <div>
                <p className="font-medium">{a.title}</p>
                <p className="mt-[3px] text-[11px] text-muted">{a.detail}</p>
                <p className="mt-[3px] text-[11px] text-muted/70">{a.when}</p>
              </div>
            </li>
          )
        })}
      </ul>
    </Panel>
  )
}
