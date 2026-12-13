import { createRootRoute, createRoute, createRouter } from '@tanstack/react-router'
import { useCallback } from 'react'
import { useTranslation } from 'react-i18next'
import { AuthGate } from './components/AuthGate'
import { ALL_NAV_ITEMS } from './components/nav'
import { ActivityPage } from './pages/ActivityPage'
import { BackupsPage } from './pages/BackupsPage'
import { DeploymentsPage } from './pages/DeploymentsPage'
import { LogsPage } from './pages/LogsPage'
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
import { SignInPage } from './pages/SignInPage'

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

const signInRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: 'connexion',
  component: SignInPage,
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
  // `deploy`, `restart`, `backup`: open the deployment, restart or backup confirmation on arrival (set by the command palette, cleared once used).
  validateSearch: (search: Record<string, unknown>): { deploy?: true; restart?: true; backup?: true } => ({
    ...(search.deploy === true || search.deploy === 'true' ? { deploy: true } : {}),
    ...(search.restart === true || search.restart === 'true' ? { restart: true } : {}),
    ...(search.backup === true || search.backup === 'true' ? { backup: true } : {}),
  }),
  component: function ProjectRoute() {
    const { projectId } = projectRoute.useParams()
    const { deploy, restart, backup } = projectRoute.useSearch()
    const navigate = projectRoute.useNavigate()
    const onConfirmed = useCallback(() => void navigate({ search: {}, replace: true }), [navigate])
    return (
      <ProjectPage
        key={projectId}
        id={projectId}
        confirmDeploy={!!deploy}
        confirmRestart={!!restart}
        confirmBackup={!!backup}
        onConfirmed={onConfirmed}
      />
    )
  },
})

const deploymentsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: 'deploiements',
  component: DeploymentsPage,
})

const logsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: 'logs',
  // A server and one of its containers: `/logs?server=…&container=…`.
  validateSearch: (search: Record<string, unknown>): { server?: string; container?: string } => ({
    ...(typeof search.server === 'string' && search.server ? { server: search.server } : {}),
    ...(typeof search.container === 'string' && search.container ? { container: search.container } : {}),
  }),
  component: function LogsRoute() {
    const { server, container } = logsRoute.useSearch()
    return <LogsPage server={server} container={container} />
  },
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
    signInRoute,
    serversRoute,
    serverRoute,
    projectsRoute,
    projectRoute,
    deploymentsRoute,
    logsRoute,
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
