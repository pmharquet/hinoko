import { Link } from '@tanstack/react-router'
import { useTranslation } from 'react-i18next'
import { useNetwork } from '../api/domains'
import { useLiveMetrics } from '../api/hub'
import type { ListeningPort, ServerSummary } from '../api/types'
import { Panel } from '../components/Panel'
import { useFormat } from '../lib/format'

/** A server's addresses, listening ports and current throughput, as its agent reports them. */
export function ServerNetworkPanel({ server, now }: { server: ServerSummary; now: number }) {
  const { t } = useTranslation()
  const format = useFormat()
  const { data: networks } = useNetwork()
  const reported = networks?.find((n) => n.server_id === server.id)
  useLiveMetrics(server.id)
  const sample = server.latest

  return (
    <Panel className="flex flex-col gap-4 px-5 py-4">
      <div className="flex flex-wrap items-baseline gap-x-4 gap-y-1">
        <Link to="/serveurs/$serverId" params={{ serverId: server.id }} className="font-medium hover:text-braise">
          {server.name}
        </Link>
        {sample && (
          <span className="text-[11.5px] text-muted">
            {t('metrics.netDetail', { rx: format.mbPerSec(sample.net_rx), tx: format.mbPerSec(sample.net_tx) })}
          </span>
        )}
        <span className="flex-1" />
        {reported && (
          <time dateTime={reported.updated_at} title={format.dateTime(reported.updated_at)} className="text-[11px] text-muted">
            {t('network.updatedAgo', { ago: format.ago(reported.updated_at, now) })}
          </time>
        )}
      </div>

      {!reported ? (
        <p className="text-muted">{t('network.noFacts')}</p>
      ) : (
        <>
          <section className="flex flex-col gap-2">
            <h3 className="text-[11px] text-muted uppercase">{t('network.addresses')}</h3>
            {reported.facts.interfaces.length === 0 ? (
              <p className="text-muted">{t('network.noAddresses')}</p>
            ) : (
              <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-[3px] text-[12px]">
                {reported.facts.interfaces.map((i) => (
                  <div key={i.name} className="contents">
                    <dt className="font-mono text-muted">{i.name || t('network.otherInterface')}</dt>
                    <dd className="min-w-0 font-mono break-all">{i.addresses.join(', ')}</dd>
                  </div>
                ))}
              </dl>
            )}
          </section>
          <section className="flex flex-col gap-2">
            <h3 className="text-[11px] text-muted uppercase">{t('network.listening')}</h3>
            {reported.facts.listening.length === 0 ? (
              <p className="text-muted">{t('network.noPorts')}</p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full min-w-[420px] text-left text-[12px]">
                  <thead className="text-[11px] text-muted">
                    <tr>
                      <th className="pr-4 pb-1 font-normal">{t('network.port')}</th>
                      <th className="pr-4 pb-1 font-normal">{t('network.protocol')}</th>
                      <th className="pr-4 pb-1 font-normal">{t('network.address')}</th>
                      <th className="pb-1 font-normal">{t('network.process')}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {reported.facts.listening.map((p) => (
                      <tr key={portKey(p)} className="border-t border-line">
                        <td className="py-[5px] pr-4 font-mono">{p.port}</td>
                        <td className="py-[5px] pr-4 font-mono uppercase">{p.protocol}</td>
                        <td className="py-[5px] pr-4 font-mono">{p.address}</td>
                        <td className="py-[5px]">{p.process ? p.process : <span className="text-muted">—</span>}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </>
      )}
    </Panel>
  )
}

const portKey = (p: ListeningPort) => `${p.protocol}/${p.address}/${p.port}/${p.pid ?? 0}`
