import {
  Activity,
  Boxes,
  Bug,
  FolderClosed,
  Globe,
  Layers,
  LogIn,
  type LucideIcon,
  Server,
  Settings,
  Shield,
  SquareTerminal,
  Swords,
  Database,
  UserRound,
} from 'lucide-react'
import type en from '../locales/en.json'

/** Key of the page's label under `nav` in the message files. */
export type NavKey = keyof typeof en.nav

export interface NavItem {
  /** URL segment; the overview has none. */
  section?: string
  key: NavKey
  icon: LucideIcon
  /** Which count to show next to the label. */
  count?: 'projects' | 'servers'
}

export const NAV_SECTIONS: { title?: keyof typeof en.navGroups; items: NavItem[] }[] = [
  {
    items: [
      { key: 'overview', icon: Layers },
      { section: 'projets', key: 'projects', icon: FolderClosed, count: 'projects' },
      { section: 'serveurs', key: 'servers', icon: Server, count: 'servers' },
      { section: 'deploiements', key: 'deployments', icon: Boxes },
    ],
  },
  {
    title: 'monitoring',
    items: [
      { section: 'activite', key: 'activity', icon: Activity },
      { section: 'logs', key: 'logs', icon: SquareTerminal },
    ],
  },
  {
    title: 'infrastructure',
    items: [
      { section: 'reseau', key: 'network', icon: Globe },
      { section: 'sauvegardes', key: 'backups', icon: Database },
    ],
  },
  {
    title: 'security',
    items: [
      { section: 'securite', key: 'security', icon: Shield },
      { section: 'vulnerabilites', key: 'vulnerabilities', icon: Bug },
      { section: 'attaques', key: 'attacks', icon: Swords },
      { section: 'connexion', key: 'signIn', icon: LogIn },
    ],
  },
]

export const SETTINGS_ITEM: NavItem = { section: 'parametres', key: 'settings', icon: Settings }

/** Reached from the user name at the bottom of the sidebar. */
export const PROFILE_ITEM: NavItem = { section: 'profil', key: 'profile', icon: UserRound }

export const ALL_NAV_ITEMS: NavItem[] = [...NAV_SECTIONS.flatMap((s) => s.items), SETTINGS_ITEM, PROFILE_ITEM]
