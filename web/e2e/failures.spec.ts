import { readFileSync } from 'node:fs'
import { type Page, expect, test } from '@playwright/test'
import { language } from './checks.ts'

// What a page shows of the requests that fail: that they did and a way to ask again, never an empty list or an endless
// loading state.

/** Each page, the requests that fail there, and how many parts of the page wait for one. */
const PARTS = [
  { path: '/', requests: /\/api\/alerts$/, parts: 1 },
  { path: '/sauvegardes', requests: /\/api\/hub-backups(\/schedule)?$/, parts: 2 },
  { path: '/projets/<id>', requests: /\/api\/(domains|backups(\/schedules)?|projects\/[^/]+\/deployments)$/, parts: 4 },
]

async function firstProject(page: Page) {
  const response = await page.request.get('/api/projects')
  expect(response.ok(), `/api/projects: ${response.status()}`).toBe(true)
  const [project]: { id: string }[] = await response.json()
  test.skip(!project, 'no project yet')
  return project.id
}

for (const { path, requests, parts } of PARTS) {
  test(`${path} with failed requests`, async ({ page }, info) => {
    const { common } = JSON.parse(readFileSync(new URL(`../src/locales/${language(info)}.json`, import.meta.url), 'utf8'))
    const retry = page.locator('main').getByRole('button', { name: common.retry, exact: true })
    const failed = new Map<string, number>()
    const fail = () =>
      page.route(requests, async (route) => {
        const url = route.request().url()
        await route.fulfill({ status: 500, json: {} })
        failed.set(url, (failed.get(url) ?? 0) + 1)
      })

    await fail()
    await page.goto(path.includes('<id>') ? path.replace('<id>', await firstProject(page)) : path)
    await expect(retry).toHaveCount(parts)

    // Asked again, they show their data.
    await page.unroute(requests)
    for (let left = parts; left > 0; left--) {
      await retry.first().click()
      await expect(retry).toHaveCount(left - 1)
    }

    // A refresh that fails, here once back online, keeps the data on screen. Each request is sent twice before it fails.
    // Asked for until then: a request still on its way from the step above is not sent again.
    failed.clear()
    await fail()
    await expect
      .poll(async () => {
        await page.evaluate(() => ['offline', 'online'].forEach((event) => window.dispatchEvent(new Event(event))))
        return [...failed.values()].filter((times) => times >= 2).length
      })
      .toBe(parts)
    await page.waitForTimeout(200)
    await expect(retry).toHaveCount(0)
  })
}

test('a project opened offline', async ({ page, context }, info) => {
  const { common } = JSON.parse(readFileSync(new URL(`../src/locales/${language(info)}.json`, import.meta.url), 'utf8'))
  const { path, requests, parts } = PARTS[2]
  const retry = page.locator('main').getByRole('button', { name: common.retry, exact: true })

  // The page's code is loaded, its data is not, then it is left inside the app.
  await page.route(requests, (route) => route.fulfill({ status: 500, json: {} }))
  await page.goto(path.replace('<id>', await firstProject(page)))
  await expect(retry).toHaveCount(parts)
  await page.locator('a[href="/"]').first().click()
  await expect(page).toHaveURL('/')

  await context.setOffline(true)
  await page.unroute(requests)
  await page.goBack()
  await expect(retry).toHaveCount(parts)

  // The data comes with the network.
  await context.setOffline(false)
  await expect(retry).toHaveCount(0)
})

test('a page opened while the session cannot be checked', async ({ page }) => {
  // No check left on its way: the page opened next would not send its own.
  await page.goto('/projets', { waitUntil: 'networkidle' })
  await expect(page.locator('main')).toBeVisible()

  await page.route(/\/api\/auth\/status$/, (route) => route.fulfill({ status: 500, json: {} }))
  const failed = page.waitForResponse((response) => response.url().endsWith('/api/auth/status') && response.status() === 500)
  await page.locator('a[href="/activite"]').first().click()
  await failed
  await page.waitForTimeout(200)
  await expect(page.locator('main')).toBeVisible()
})

test('the bell with failed requests', async ({ page }, info) => {
  const { common, shell } = JSON.parse(readFileSync(new URL(`../src/locales/${language(info)}.json`, import.meta.url), 'utf8'))
  await page.route(/\/api\/(alerts|activity\?.*)$/, (route) => route.fulfill({ status: 500, json: {} }))
  await page.goto('/serveurs')
  await page.locator('header [aria-haspopup="dialog"]').click()
  const popover = page.getByRole('dialog', { name: shell.notifications })
  await expect(popover.getByRole('button', { name: common.retry, exact: true })).toHaveCount(2)
})
