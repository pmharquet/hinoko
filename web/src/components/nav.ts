import {
  Activity,
  Boxes,
  FolderClosed,
  Globe,
  Layers,
  type LucideIcon,
  Server,
  Settings,
  Shield,
  SquareTerminal,
  Database,
} from 'lucide-react'

export interface NavItem {
  /** URL segment; the overview has none. */
  section?: string
  label: string
  icon: LucideIcon
  /** Which count to show next to the label. */
  count?: 'projects' | 'servers'
}

export const NAV_SECTIONS: { title?: string; items: NavItem[] }[] = [
  {
    items: [
      { label: 'Vue d’ensemble', icon: Layers },
      { section: 'projets', label: 'Projets', icon: FolderClosed, count: 'projects' },
      { section: 'serveurs', label: 'Serveurs', icon: Server, count: 'servers' },
      { section: 'deploiements', label: 'Déploiements', icon: Boxes },
      { section: 'activite', label: 'Activité', icon: Activity },
      { section: 'logs', label: 'Logs', icon: SquareTerminal },
    ],
  },
  {
    title: 'Infrastructure',
    items: [
      { section: 'reseau', label: 'Réseau & domaines', icon: Globe },
      { section: 'sauvegardes', label: 'Sauvegardes', icon: Database },
      { section: 'securite', label: 'Sécurité', icon: Shield },
    ],
  },
]

export const SETTINGS_ITEM: NavItem = { section: 'parametres', label: 'Paramètres', icon: Settings }

export const ALL_NAV_ITEMS: NavItem[] = [...NAV_SECTIONS.flatMap((s) => s.items), SETTINGS_ITEM]
