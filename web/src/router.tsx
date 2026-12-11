import { createRootRoute, createRoute, createRouter } from '@tanstack/react-router'
import { AuthGate } from './components/AuthGate'
import { ALL_NAV_ITEMS } from './components/nav'
import { OverviewPage } from './pages/OverviewPage'
import { PlaceholderPage } from './pages/PlaceholderPage'

const rootRoute = createRootRoute({ component: AuthGate })

const overviewRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/',
  component: OverviewPage,
})

const sectionRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '$section',
  component: function SectionPage() {
    const { section } = sectionRoute.useParams()
    const item = ALL_NAV_ITEMS.find((i) => i.section === section)
    return <PlaceholderPage title={item?.label ?? 'Page introuvable'} />
  },
})

export const router = createRouter({
  routeTree: rootRoute.addChildren([overviewRoute, sectionRoute]),
  defaultPreload: 'intent',
})

declare module '@tanstack/react-router' {
  interface Register {
    router: typeof router
  }
}
