import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Panel } from '../components/Panel'
import { PixelFlame } from '../components/PixelFlame'
import { CodeBlock } from '../components/CodeBlock'
import { TONE_HEX } from '../lib/tones'
import { AddServerButton, AddServerDialog } from '../servers/AddServerDialog'

/** First run: no agent has ever registered with the hub. */
export function NoServers() {
  const { t } = useTranslation()
  const [adding, setAdding] = useState(false)
  return (
    <Panel className="flex flex-col gap-5 px-6 py-6">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-4">
        <PixelFlame color={TONE_HEX.veille} scale={2} />
        <div className="min-w-0 flex-1">
          <h2 className="text-[14px] font-medium">{t('noServers.title')}</h2>
          <p className="mt-1 text-muted">{t('noServers.hint')}</p>
        </div>
        <AddServerButton onClick={() => setAdding(true)} />
      </div>
      <div className="flex flex-col gap-2 border-t border-line pt-4">
        <p className="text-[11.5px] text-muted">{t('noServers.cli')}</p>
        <CodeBlock code={`docker compose run --rm hub token create ${t('noServers.exampleName')}`} />
      </div>
      {adding && <AddServerDialog onClose={() => setAdding(false)} />}
    </Panel>
  )
}
