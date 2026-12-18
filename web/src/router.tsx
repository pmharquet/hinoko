import { createRootRoute, createRoute, createRouter, lazyRouteComponent } from '@tanstack/react-router'
import { useCallback } from 'react'
import { useTranslation } from 'react-i18next'
import { AuthGate } from './components/AuthGate'
import { PlaceholderPage } from './pages/PlaceholderPage'

// Each page is its own chunk, fetched when the route is first opened (or previewed on hover).
const ActivityPage = lazyRouteComponent(() => import('./pages/ActivityPage'), 'ActivityPage')
const AlertPage = lazyRouteComponent(() => import('./pages/AlertPage'), 'AlertPage')
const AttacksPage = lazyRouteComponent(() => import('./pages/AttacksPage'), 'AttacksPage')
const BackupsPage = lazyRouteComponent(() => import('./pages/BackupsPage'), 'BackupsPage')
const DeploymentsPage = lazyRouteComponent(() => import('./pages/DeploymentsPage'), 'DeploymentsPage')
const LogsPage = lazyRouteComponent(() => import('./pages/LogsPage'), 'LogsPage')
const NetworkPage = lazyRouteComponent(() => import('./pages/NetworkPage'), 'NetworkPage')
const OverviewPage = lazyRouteComponent(() => import('./pages/OverviewPage'), 'OverviewPage')
const ProfilePage = lazyRouteComponent(() => import('./pages/ProfilePage'), 'ProfilePage')
const SecurityPage = lazyRouteComponent(() => import('./pages/SecurityPage'), 'SecurityPage')
const VulnerabilitiesPage = lazyRouteComponent(() => import('./pages/VulnerabilitiesPage'), 'VulnerabilitiesPage')
const ProjectPage = lazyRouteComponent(() => import('./pages/ProjectPage'), 'ProjectPage')
const ProjectsPage = lazyRouteComponent(() => import('./pages/ProjectsPage'), 'ProjectsPage')
const ServerPage = lazyRouteComponent(() => import('./pages/ServerPage'), 'ServerPage')
const ServersPage = lazyRouteComponent(() => import('./pages/ServersPage'), 'ServersPage')
const SettingsPage = lazyRouteComponent(() => import('./pages/SettingsPage'), 'SettingsPage')
const SignInPage = lazyRouteComponent(() => import('./pages/SignInPage'), 'SignInPage')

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

const vulnerabilitiesRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: 'vulnerabilites',
  component: VulnerabilitiesPage,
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
  component: ServerPage,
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

const attacksRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: 'attaques',
  // One server: `/attaques?server=…`; every server and the hub without.
  validateSearch: (search: Record<string, unknown>): { server?: string } => ({
    ...(typeof search.server === 'string' && search.server ? { server: search.server } : {}),
  }),
  component: function AttacksRoute() {
    const { server } = attacksRoute.useSearch()
    return <AttacksPage server={server} />
  },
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

const alertRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: 'alertes/$alertId',
  component: function AlertRoute() {
    const { alertId } = alertRoute.useParams()
    return <AlertPage key={alertId} id={alertId} />
  },
})

const sectionRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '$section',
  // Every section of the menu has its own route: anything else doesn't exist.
  component: function NotFoundPage() {
    const { t } = useTranslation()
    return <PlaceholderPage title={t('shell.notFound')} />
  },
})

export const router = createRouter({
  routeTree: rootRoute.addChildren([
    overviewRoute,
    profileRoute,
    securityRoute,
    vulnerabilitiesRoute,
    signInRoute,
    serversRoute,
    serverRoute,
    projectsRoute,
    projectRoute,
    deploymentsRoute,
    logsRoute,
    networkRoute,
    attacksRoute,
    activityRoute,
    alertRoute,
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
