import { FolderClosed } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { Panel } from '../components/Panel'

export function ProjectsSection() {
  const { t } = useTranslation()
  return (
    <section className="flex flex-col gap-4">
      <h2 className="text-[14px] font-medium">{t('projects.title')}</h2>
      <Panel className="flex items-center gap-3 px-[18px] py-[18px] text-muted">
        <FolderClosed className="size-4 shrink-0" strokeWidth={1.75} />
        <p>{t('projects.soon')}</p>
      </Panel>
    </section>
  )
}
