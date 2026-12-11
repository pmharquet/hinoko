import { Link } from '@tanstack/react-router'
import { Ellipsis, GitBranch, Layers } from 'lucide-react'
import { type ProjectStatus, demoProjectCount, demoProjects } from '../api/demo'
import { Panel } from '../components/Panel'
import { StatusPill, type Tone } from '../components/StatusPill'

const STATUS: Record<ProjectStatus, { tone: Tone; label: string }> = {
  online: { tone: 'ok', label: 'En ligne' },
  idle: { tone: 'veille', label: 'En veille' },
  deploying: { tone: 'encours', label: 'Déploiement' },
  failed: { tone: 'panne', label: 'En panne' },
}

export function ProjectsSection() {
  return (
    <section className="flex flex-col gap-4">
      <div className="flex items-center justify-between">
        <h2 className="flex items-baseline gap-3 text-[14px] font-medium">
          Vos projets <span className="text-[11px] font-normal text-muted">{demoProjectCount}</span>
        </h2>
        <Link to="/$section" params={{ section: 'projets' }} className="flex items-center gap-2 text-[11px] text-muted hover:text-fg">
          Tous les projets <Layers className="size-[14px]" strokeWidth={1.5} />
        </Link>
      </div>
      <div className="grid grid-cols-1 gap-[14px] md:grid-cols-2 xl:grid-cols-3">
        {demoProjects.map((p) => (
          <Panel key={p.name} className="flex flex-col px-[18px] py-[18px]">
            <div className="flex items-start gap-3">
              <span className="grid size-8 place-items-center rounded-md bg-line/70 font-semibold">{p.initial}</span>
              <div className="flex-1">
                <p className="font-medium">{p.name}</p>
                <p className="text-[11px] text-muted">{p.domain}</p>
              </div>
              <Ellipsis className="size-4 text-muted" />
            </div>
            <div className="mt-4 flex items-center justify-between border-b border-line pb-4">
              <StatusPill tone={STATUS[p.status].tone} flame bare>
                <span className="font-normal">{STATUS[p.status].label}</span>
              </StatusPill>
              <span className="text-[11px] text-muted">{p.framework}</span>
            </div>
            <p className="mt-4 text-[11px] text-muted">{p.lastCommit}</p>
            <div className="mt-2 flex items-center justify-between text-[11px] text-muted">
              <span className="flex items-center gap-2">
                <GitBranch className="size-3" /> {p.branch}
              </span>
              <span>{p.updated}</span>
            </div>
          </Panel>
        ))}
      </div>
    </section>
  )
}
