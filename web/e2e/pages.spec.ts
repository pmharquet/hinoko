import { type Page, expect, test } from '@playwright/test'

const username = process.env.E2E_USERNAME ?? ''
const password = process.env.E2E_PASSWORD ?? ''

/** The pages of the sidebar, the settings and the profile. */
const PAGES = ['/', '/serveurs', '/projets', '/deploiements', '/activite', '/logs', '/reseau', '/sauvegardes', '/securite', '/connexion', '/parametres', '/profil']

/** Elements whose text should never spill out of their box. */
const BOXES = 'button, label, th, h1, h2, h3, [role="tab"], [role="menuitem"]'

/**
 * What sticks out sideways: the page past the window, content past the right edge of `main` (which clips it), or a
 * text past its box. Content in a box that scrolls or clips on purpose, such as text cut with an ellipsis, is left alone.
 */
function overflows(boxes: string) {
  const found: string[] = []
  const describe = (el: Element) => `<${el.tagName.toLowerCase()}> "${el.textContent?.trim().replace(/\s+/g, ' ').slice(0, 60)}"`
  const root = document.documentElement
  if (root.scrollWidth > root.clientWidth) found.push(`the page is ${root.scrollWidth - root.clientWidth}px wider than the window`)
  const main = document.querySelector('main')
  if (main) {
    const edge = main.getBoundingClientRect().right + 1
    const clipped = (el: Element) => {
      for (let box = el.parentElement; box && box !== main; box = box.parentElement) {
        if (getComputedStyle(box).overflowX !== 'visible') return true
      }
      return false
    }
    for (const el of main.querySelectorAll('*')) {
      const right = el.getBoundingClientRect().right
      // The outermost one only.
      if (right <= edge || (el.parentElement && el.parentElement !== main && el.parentElement.getBoundingClientRect().right > edge)) continue
      if (!clipped(el)) found.push(`${describe(el)} goes ${Math.round(right - edge)}px past the page's right edge`)
    }
  }
  for (const el of document.querySelectorAll<HTMLElement>(boxes)) {
    if (el.clientWidth === 0 || getComputedStyle(el).overflowX !== 'visible') continue
    const excess = el.scrollWidth - el.clientWidth
    if (excess > 1) found.push(`${describe(el)} is ${excess}px wider than its box`)
  }
  return found
}

/** A server's and a project's own page, when the hub has one. */
async function ownPages(page: Page) {
  const first = async (path: string) => {
    const response = await page.request.get(path)
    expect(response.ok(), `${path}: ${response.status()}`).toBe(true)
    const items: { id: string }[] = await response.json()
    return items[0]?.id
  }
  const server = await first('/api/servers')
  const project = await first('/api/projects')
  return [server && `/serveurs/${server}`, project && `/projets/${project}`].filter((p): p is string => !!p)
}

test('signs in and opens the main pages without errors or overflow', async ({ page }, info) => {
  expect(username && password, 'set E2E_USERNAME and E2E_PASSWORD to an account of the hub').toBeTruthy()
  const lang = (info.project.use.locale ?? '').split('-')[0]
  let signedIn = false
  const errors: string[] = []
  // Before the sign-in, the hub answers 401 to the app's first calls.
  page.on('console', (message) => {
    if (signedIn && message.type() === 'error') errors.push(`${new URL(page.url()).pathname}: ${message.text()}`)
  })
  page.on('pageerror', (error) => errors.push(`${new URL(page.url()).pathname}: ${error.message}`))

  await page.goto('/')
  await expect(page.locator('html')).toHaveAttribute('lang', lang)
  expect.soft(await page.evaluate(overflows, BOXES), 'sign-in page').toEqual([])
  await page.locator('input[autocomplete="username"]').fill(username)
  await page.locator('input[autocomplete="current-password"]').fill(password)
  await page.locator('button[type="submit"]').click()
  await expect(page.getByRole('navigation').first()).toBeVisible()
  signedIn = true

  for (const path of [...PAGES, ...(await ownPages(page))]) {
    await page.goto(path)
    await expect(page.locator('h1').first(), path).toBeVisible()
    await page.waitForLoadState('networkidle')
    await expect(page.locator('html')).toHaveAttribute('lang', lang)
    expect.soft(await page.evaluate(overflows, BOXES), path).toEqual([])
  }
  expect(errors).toEqual([])
})
