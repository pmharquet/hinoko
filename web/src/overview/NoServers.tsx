import { Panel } from '../components/Panel'
import { PixelFlame } from '../components/PixelFlame'
import { TONE_HEX } from '../lib/tones'

const code = 'block overflow-x-auto rounded-md border border-line bg-bg px-3 py-2 font-mono text-[11.5px] whitespace-pre text-fg'

/** First run: no agent has ever registered with the hub. */
export function NoServers() {
  const hubUrl = `${location.protocol === 'https:' ? 'wss' : 'ws'}://${location.host}/api/agent`
  return (
    <Panel className="flex flex-col gap-5 px-6 py-6">
      <div className="flex items-center gap-3">
        <PixelFlame color={TONE_HEX.veille} scale={2} />
        <div>
          <h2 className="text-[14px] font-medium">Aucun serveur pour l’instant</h2>
          <p className="mt-1 text-muted">Ajoute un premier agent pour allumer ton foyer.</p>
        </div>
      </div>
      <ol className="flex list-decimal flex-col gap-4 pl-5 marker:text-muted">
        <li className="flex flex-col gap-2">
          <span>Sur le hub, crée le jeton du serveur (il n’est affiché qu’une fois) :</span>
          <code className={code}>docker compose run --rm hub token create mon-serveur</code>
        </li>
        <li className="flex flex-col gap-2">
          <span>Sur le serveur, démarre l’agent avec ce jeton :</span>
          <code className={code}>
            {`docker run -d --name hinoko-agent --restart unless-stopped --pid host \\
  -e HINOKO_HUB_URL=${hubUrl} \\
  -e HINOKO_AGENT_TOKEN=<jeton> \\
  hinoko-agent`}
          </code>
        </li>
      </ol>
      <p className="text-[11px] text-muted">Le serveur apparaît ici dès que l’agent se connecte.</p>
    </Panel>
  )
}
