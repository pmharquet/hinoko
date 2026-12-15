import { Link } from '@tanstack/react-router'
import { TriangleAlert } from 'lucide-react'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useServers } from '../api/hub'
import type { ServerCredentials } from '../api/types'
import { CodeBlock } from '../components/CodeBlock'
import { DocsLink } from '../components/DocsLink'
import { StatusPill } from '../components/StatusPill'
import { pageHubUrl } from '../lib/hubAddress'

const CONTAINER = 'hinoko-agent'

/** Shown in place of the action that would issue credentials the agent could not use. */
export function HttpsFirst() {
  const { t } = useTranslation()
  return (
    <p role="alert" className="text-surveiller">
      {t('setup.httpsFirst')} <DocsLink section="addServer" />
    </p>
  )
}

export const removeAgentCommand = `docker rm -f ${CONTAINER}`

/**
 * How to install (or, with `replacing`, reconfigure) a server's agent with
 * freshly issued credentials, then whether it connected.
 */
export function AgentSetup({ credentials, replacing = false, onOpen }: { credentials: ServerCredentials; replacing?: boolean; onOpen?: () => void }) {
  const { t } = useTranslation()
  const { name, token, vpn, hub_version } = credentials
  // Never a clear-text URL to a public host: the agent would refuse it.
  const hubUrl = credentials.hub_url ?? pageHubUrl()
  // The release image of the hub's own version: the agent and the hub speak the same protocol.
  const run = [
    ...(replacing ? [`${removeAgentCommand}`] : []),
    `docker run -d --name ${CONTAINER} --restart unless-stopped --pid host \\
  -v /:/host -e HINOKO_HOST_ROOT=/host \\
  -e HINOKO_HUB_URL=${hubUrl} \\
  -e HINOKO_AGENT_TOKEN=${token} \\
  ghcr.io/pmharquet/hinoko-agent:v${hub_version}`,
  ].join('\n')

  return (
    <div className="flex flex-col gap-5">
      <p role="note" className="flex gap-2 rounded-md border border-surveiller/30 bg-surveiller/8 px-3 py-2 text-surveiller">
        <TriangleAlert className="mt-[2px] size-[14px] shrink-0" />
        <span>{vpn ? t('setup.onceVpn') : t('common.tokenOnce')}</span>
      </p>
      <ol className="flex list-decimal flex-col gap-4 pl-5 marker:text-muted">
        {vpn && (
          <li className="flex min-w-0 flex-col gap-2">
            <span>{t('setup.vpn', { path: '/etc/wireguard/hinoko.conf' })}</span>
            <CodeBlock code={vpn.config} label="hinoko.conf" download="hinoko.conf" />
            {vpn.endpoint_missing && <p className="text-[11.5px] text-surveiller">{t('setup.endpointMissing')}</p>}
            <span>{replacing ? t('setup.vpnRestart') : t('setup.vpnStart')}</span>
            <CodeBlock
              code={
                replacing
                  ? 'sudo systemctl restart wg-quick@hinoko'
                  : 'sudo chmod 600 /etc/wireguard/hinoko.conf\nsudo systemctl enable --now wg-quick@hinoko'
              }
            />
          </li>
        )}
        <li className="flex min-w-0 flex-col gap-2">
          {hubUrl ? (
            <>
              <span>{replacing ? t('setup.replace') : t('setup.run')}</span>
              <CodeBlock code={run} />
              <p className="text-[11.5px] text-muted">
                {t('setup.files')} <DocsLink section="addServer" />
              </p>
            </>
          ) : (
            // Issued anyway (the page's address changed): never hide the token.
            <>
              <HttpsFirst />
              <CodeBlock code={token} label="HINOKO_AGENT_TOKEN" />
            </>
          )}
        </li>
      </ol>
      <Connection name={name} onOpen={onOpen} />
    </div>
  )
}

/** Waits for the agent: once it connects with the new token, links to the server. */
function Connection({ name, onOpen }: { name: string; onOpen?: () => void }) {
  const { t } = useTranslation()
  const { data: servers = [] } = useServers()
  const server = servers.find((s) => s.name === name)
  const online = !!server?.online
  // After a token change, the old connection lingers for a few seconds: wait for it to drop.
  const [wasOnline] = useState(online)
  const [dropped, setDropped] = useState(false)
  if (!online && wasOnline && !dropped) setDropped(true)
  const connected = online && (!wasOnline || dropped)

  return (
    <div className="flex flex-wrap items-center gap-3 rounded-md border border-line px-3 py-[10px]" aria-live="polite">
      {connected ? (
        <StatusPill tone="ok" flame bare>
          {t('setup.connected', { name })}
        </StatusPill>
      ) : (
        <StatusPill tone="veille" flame bare>
          {t('setup.waiting')}
        </StatusPill>
      )}
      <span className="flex-1" />
      {connected && server && (
        <Link to="/serveurs/$serverId" params={{ serverId: server.id }} onClick={onOpen} className="text-[12px] text-braise hover:underline">
          {t('setup.open')}
        </Link>
      )}
    </div>
  )
}
