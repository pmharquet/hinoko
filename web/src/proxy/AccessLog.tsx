import { Link } from '@tanstack/react-router'
import { ScrollText } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { useSetAccessLog } from '../api/proxy'
import type { ProxyOverview } from '../api/types'
import { DocsLink } from '../components/DocsLink'
import { useApiError } from '../lib/apiError'
import { logsLink } from '../lib/containers'
import { SECONDARY } from '../lib/styles'

/** The reverse proxy's access log: turning it on writes each request for a routed domain to the output of `hinoko-proxy`, which the Logs page shows. */
export function AccessLog({ proxy }: { proxy: ProxyOverview }) {
  const { t } = useTranslation()
  const errorText = useApiError()
  const set = useSetAccessLog(proxy.server_id)
  return (
    <div className="flex flex-col gap-2 border-t border-line px-5 py-4 first:border-t-0">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
        <h3 className="text-[11px] font-medium tracking-wide text-muted uppercase">{t('proxy.accessLog.title')}</h3>
        {proxy.access_log && <span className="text-[11.5px] text-ok">{t('proxy.accessLog.on')}</span>}
        <span className="flex-1" />
        {proxy.access_log && (
          <Link {...logsLink(proxy.server_id, 'hinoko-proxy')} className={`${SECONDARY} flex items-center gap-2`}>
            <ScrollText className="size-[12px]" aria-hidden="true" />
            {t('proxy.accessLog.logs')}
          </Link>
        )}
        <button type="button" className={SECONDARY} disabled={set.isPending} onClick={() => set.mutate(!proxy.access_log)}>
          {proxy.access_log ? t('common.turnOff') : t('common.turnOn')}
        </button>
      </div>
      <p className="text-[11.5px] text-muted">
        {t('proxy.accessLog.hint')} <DocsLink section="accessLog" />
      </p>
      {proxy.access_log_outdated && (
        <p role="status" className="text-attention">
          {t('proxy.accessLog.outdated')}
        </p>
      )}
      {set.isError && (
        <p role="alert" className="text-panne">
          {errorText(set.error)}
        </p>
      )}
    </div>
  )
}
