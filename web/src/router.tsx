import { createRootRoute, createRoute, createRouter } from '@tanstack/react-router'
import { useTranslation } from 'react-i18next'
import { useServers } from './api/hub'
import { AuthGate } from './components/AuthGate'
import { ALL_NAV_ITEMS } from './components/nav'
import { OverviewPage } from './pages/OverviewPage'
import { PlaceholderPage } from './pages/PlaceholderPage'
import { ProfilePage } from './pages/ProfilePage'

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

const sectionRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '$section',
  // `?serveur=<id>` selects a server on the servers page (set by the command palette).
  validateSearch: (search: Record<string, unknown>): { serveur?: string } =>
    typeof search.serveur === 'string' ? { serveur: search.serveur } : {},
  component: function SectionPage() {
    const { t } = useTranslation()
    const { section } = sectionRoute.useParams()
    const { serveur } = sectionRoute.useSearch()
    const { data: servers } = useServers()
    const item = ALL_NAV_ITEMS.find((i) => i.section === section)
    const selected = section === 'serveurs' ? servers?.find((s) => s.id === serveur) : undefined
    return (
      <PlaceholderPage
        title={item ? t(`nav.${item.key}`) : t('shell.notFound')}
        detail={selected && t('placeholder.selectedServer', { name: selected.name })}
      />
    )
  },
})

export const router = createRouter({
  routeTree: rootRoute.addChildren([overviewRoute, profileRoute, sectionRoute]),
  defaultPreload: 'intent',
})

declare module '@tanstack/react-router' {
  interface Register {
    router: typeof router
  }
}
