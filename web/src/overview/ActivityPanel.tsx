import { Panel } from '../components/Panel'

export function ActivityPanel() {
  return (
    <Panel className="flex flex-col gap-3 px-5 py-5">
      <h2 className="text-[14px] font-medium">Activité récente</h2>
      <p className="text-muted">Aucune activité pour l’instant.</p>
      <p className="text-[11px] text-muted/70">Déploiements, sauvegardes et redémarrages apparaîtront ici : bientôt disponible.</p>
    </Panel>
  )
}
