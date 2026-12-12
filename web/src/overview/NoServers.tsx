import { useTranslation } from 'react-i18next'
import { Panel } from '../components/Panel'
import { PixelFlame } from '../components/PixelFlame'
import { TONE_HEX } from '../lib/tones'

const code = 'block overflow-x-auto rounded-md border border-line bg-bg px-3 py-2 font-mono text-[11.5px] whitespace-pre text-fg'

/** First run: no agent has ever registered with the hub. */
export function NoServers() {
  const { t } = useTranslation()
  const hubUrl = `${location.protocol === 'https:' ? 'wss' : 'ws'}://${location.host}/api/agent`
  return (
    <Panel className="flex flex-col gap-5 px-6 py-6">
      <div className="flex items-center gap-3">
        <PixelFlame color={TONE_HEX.veille} scale={2} />
        <div>
          <h2 className="text-[14px] font-medium">{t('noServers.title')}</h2>
          <p className="mt-1 text-muted">{t('noServers.hint')}</p>
        </div>
      </div>
      <ol className="flex list-decimal flex-col gap-4 pl-5 marker:text-muted">
        <li className="flex flex-col gap-2">
          <span>{t('noServers.step1')}</span>
          <code className={code}>{`docker compose run --rm hub token create ${t('noServers.exampleName')}`}</code>
        </li>
        <li className="flex flex-col gap-2">
          <span>{t('noServers.step2')}</span>
          <code className={code}>
            {`docker run -d --name hinoko-agent --restart unless-stopped --pid host \\
  -v /:/host -e HINOKO_HOST_ROOT=/host \\
  -e HINOKO_HUB_URL=${hubUrl} \\
  -e HINOKO_AGENT_TOKEN=<${t('noServers.tokenPlaceholder')}> \\
  hinoko-agent`}
          </code>
        </li>
      </ol>
      <p className="text-[11px] text-muted">{t('noServers.footer')}</p>
    </Panel>
  )
}
