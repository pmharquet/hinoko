import { createRootRoute, createRoute, createRouter } from '@tanstack/react-router'
import { useCallback } from 'react'
import { useTranslation } from 'react-i18next'
import { AuthGate } from './components/AuthGate'
import { ALL_NAV_ITEMS } from './components/nav'
import { ActivityPage } from './pages/ActivityPage'
import { BackupsPage } from './pages/BackupsPage'
import { DeploymentsPage } from './pages/DeploymentsPage'
import { NetworkPage } from './pages/NetworkPage'
import { OverviewPage } from './pages/OverviewPage'
import { PlaceholderPage } from './pages/PlaceholderPage'
import { ProfilePage } from './pages/ProfilePage'
import { SecurityPage } from './pages/SecurityPage'
import { ProjectPage } from './pages/ProjectPage'
import { ProjectsPage } from './pages/ProjectsPage'
import { ServerPage } from './pages/ServerPage'
import { ServersPage } from './pages/ServersPage'
import { SettingsPage } from './pages/SettingsPage'

const rootRoute = createRootRoute({ component: AuthGate })

const overviewRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/',
  component: OverviewPage,
})

const profileRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: 'profil',
  component: ProfilePage,
})

const securityRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: 'securite',
  component: SecurityPage,
})

const serversRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: 'serveurs',
  component: ServersPage,
})

const serverRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: 'serveurs/$serverId',
  component: function ServerRoute() {
    const { serverId } = serverRoute.useParams()
    return <ServerPage key={serverId} id={serverId} />
  },
})

const projectsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: 'projets',
  component: ProjectsPage,
})

const projectRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: 'projets/$projectId',
  // `deploy`, `backup`: open the deployment or backup confirmation on arrival (set by the command palette, cleared once used).
  validateSearch: (search: Record<string, unknown>): { deploy?: true; backup?: true } => ({
    ...(search.deploy === true || search.deploy === 'true' ? { deploy: true as const } : {}),
    ...(search.backup === true || search.backup === 'true' ? { backup: true as const } : {}),
  }),
  component: function ProjectRoute() {
    const { projectId } = projectRoute.useParams()
    const { deploy, backup } = projectRoute.useSearch()
    const navigate = projectRoute.useNavigate()
    const onConfirmed = useCallback(() => void navigate({ search: {}, replace: true }), [navigate])
    return <ProjectPage key={projectId} id={projectId} confirmDeploy={!!deploy} confirmBackup={!!backup} onConfirmed={onConfirmed} />
  },
})

const deploymentsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: 'deploiements',
  component: DeploymentsPage,
})

const networkRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: 'reseau',
  component: NetworkPage,
})

const settingsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: 'parametres',
  component: SettingsPage,
})

const activityRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: 'activite',
  component: ActivityPage,
})

const backupsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: 'sauvegardes',
  component: BackupsPage,
})

const sectionRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '$section',
  component: function SectionPage() {
    const { t } = useTranslation()
    const { section } = sectionRoute.useParams()
    const item = ALL_NAV_ITEMS.find((i) => i.section === section)
    return <PlaceholderPage title={item ? t(`nav.${item.key}`) : t('shell.notFound')} />
  },
})

export const router = createRouter({
  routeTree: rootRoute.addChildren([
    overviewRoute,
    profileRoute,
    securityRoute,
    serversRoute,
    serverRoute,
    projectsRoute,
    projectRoute,
    deploymentsRoute,
    networkRoute,
    activityRoute,
    backupsRoute,
    settingsRoute,
    sectionRoute,
  ]),
  defaultPreload: 'intent',
})

declare module '@tanstack/react-router' {
  interface Register {
    router: typeof router
  }
}
