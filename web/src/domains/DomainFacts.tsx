import { useTranslation } from 'react-i18next'
import type { DomainSummary } from '../api/types'
import { useFormat } from '../lib/format'

/** What the last check of a domain found, one fact per line. */
export function DomainFacts({ domain }: { domain: DomainSummary }) {
  const { t } = useTranslation()
  const format = useFormat()
  const { check } = domain
  if (!check) return <p className="text-muted">{t('domains.notChecked')}</p>

  const { https, certificate: cert } = check
  const [first, second, ...more] = check.addresses
  const addresses = [first, second].filter(Boolean).join(', ')
  const pointing = check.points_to_server === null ? t('domains.pointsUnknown') : check.points_to_server ? t('domains.pointsYes') : t('domains.pointsNo')

  return (
    <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-[3px] text-[11.5px]">
      <Fact label={t('domains.factDns')}>
        {addresses ? (
          <span className="font-mono" title={check.addresses.join('\n')}>
            {addresses}
            {more.length > 0 && <span className="text-muted"> {t('domains.moreAddresses', { count: more.length })}</span>}
          </span>
        ) : (
          <span className="text-muted">{t('domains.noAddress')}</span>
        )}
      </Fact>
      <Fact label={t('domains.factServer')}>{pointing}</Fact>
      {https && (
        <Fact label={t('domains.factHttps')}>
          {https.status !== null ? t('domains.http', { code: https.status, ms: https.latency_ms ?? 0 }) : <span className="text-muted">{t('domains.noAnswer')}</span>}
        </Fact>
      )}
      {cert && (
        <Fact label={t('domains.factCertificate')}>
          <span title={cert.error ?? undefined}>{t('domains.certDetail', { issuer: cert.issuer, date: format.date(cert.not_after) })}</span>
        </Fact>
      )}
    </dl>
  )
}

function Fact({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <>
      <dt className="text-muted">{label}</dt>
      <dd className="min-w-0 truncate">{children}</dd>
    </>
  )
}

/** The reasons a domain is not ok. */
export function DomainProblems({ domain }: { domain: DomainSummary }) {
  const { t } = useTranslation()
  if (domain.problems.length === 0) return null
  return (
    <ul className={`flex flex-col gap-[2px] text-[11.5px] ${domain.status === 'down' ? 'text-panne' : 'text-attention'}`}>
      {domain.problems.map((problem) => (
        <li key={problem}>{t(`domainProblem.${problem}`, { port: domain.port ?? '' })}</li>
      ))}
    </ul>
  )
}
