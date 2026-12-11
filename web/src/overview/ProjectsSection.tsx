import { FolderClosed } from 'lucide-react'
import { Panel } from '../components/Panel'

export function ProjectsSection() {
  return (
    <section className="flex flex-col gap-4">
      <h2 className="text-[14px] font-medium">Vos projets</h2>
      <Panel className="flex items-center gap-3 px-[18px] py-[18px] text-muted">
        <FolderClosed className="size-4 shrink-0" strokeWidth={1.75} />
        <p>Les projets arrivent bientôt : ils s’afficheront ici.</p>
      </Panel>
    </section>
  )
}
