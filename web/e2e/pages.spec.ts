import { expect, test } from '@playwright/test'
import { checkPage } from './checks.ts'

// Signed in by sign-in.setup.ts, in the project's locale.

/** The pages of the sidebar, the settings and the profile. */
const PAGES = ['/', '/serveurs', '/projets', '/deploiements', '/activite', '/logs', '/reseau', '/sauvegardes', '/securite', '/connexion', '/parametres', '/profil']

for (const path of PAGES) {
  test(path, async ({ page }, info) => {
    await checkPage(page, info, path)
  })
}

// The own page of the first server and the first project.
for (const [api, route] of [
  ['/api/servers', '/serveurs'],
  ['/api/projects', '/projets'],
] as const) {
  test(`${route}/<id>`, async ({ page }, info) => {
    const response = await page.request.get(api)
    expect(response.ok(), `${api}: ${response.status()}`).toBe(true)
    const items: { id: string }[] = await response.json()
    test.skip(items.length === 0, `${api}: none yet`)
    await checkPage(page, info, `${route}/${items[0].id}`)
  })
}
