import type { ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { useAbout } from '../api/settings'
import { type DocsSection, docsUrl } from '../lib/docs'

/** "Learn more", or `children`: a part of the docs, as they are at the hub's version, in a new tab. */
export function DocsLink({ section, children }: { section: DocsSection; children?: ReactNode }) {
  const { t } = useTranslation()
  const { data: about } = useAbout()
  return (
    <a
      href={docsUrl(section, about?.hub_version)}
      target="_blank"
      rel="noreferrer noopener"
      className="whitespace-nowrap underline decoration-dotted underline-offset-2 hover:text-braise"
    >
      {children ?? t('common.learnMore')}
    </a>
  )
}
