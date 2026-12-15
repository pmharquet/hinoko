import { Link } from '@tanstack/react-router'
import { Swords } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { useAttacks } from '../api/attacks'
import { BarHistory } from '../components/BarHistory'
import { Panel } from '../components/Panel'
import { useFormat } from '../lib/format'
import { TONE_HEX } from '../lib/tones'

/** The attempts to get in of the last 24 hours, on every server and the hub. */
export function AttacksSection() {
  const { t } = useTranslation()
  const format = useFormat()
  const { data: report } = useAttacks('24h')
  if (!report) return null
  const top = report.countries[0]

  return (
    <section className="flex flex-col gap-4">
      <div className="flex items-center gap-2">
        <h2 className="text-[14px] font-medium">{t('nav.attacks')}</h2>
        <span className="flex-1" />
        <Link to="/attaques" className="flex items-center gap-2 text-[11px] text-muted transition-colors hover:text-fg">
          {t('activity.viewAll')}
          <Swords className="size-[13px]" strokeWidth={1.75} />
        </Link>
      </div>
      <Panel className="flex flex-col gap-4 px-5 py-4 sm:flex-row sm:items-center sm:gap-8">
        {report.total === 0 ? (
          <p className="text-muted">{t('attacks.overview.none')}</p>
        ) : (
          <>
            <div className="flex shrink-0 flex-col">
              <span className="text-[22px] leading-tight font-semibold tabular-nums">{format.integer(report.total)}</span>
              <span className="text-[11px] text-muted">{t('attacks.overview.attempts', { count: report.total })}</span>
            </div>
            <div className="flex shrink-0 flex-col gap-[2px] text-[12px]">
              <span>{t('attacks.addressCount', { count: report.addresses })}</span>
              {top && <span className="text-muted">{t('attacks.overview.mostFrom', { country: format.region(top.code) })}</span>}
            </div>
            <div className="min-w-0 flex-1">
              <BarHistory values={report.timeline.map((b) => b.ssh + b.http + b.hub)} from="#3b3341" to={TONE_HEX.braise} height={36} />
            </div>
          </>
        )}
      </Panel>
    </section>
  )
}
