import { expect, test as setup } from '@playwright/test'
import { BOXES, language, overflows, watchErrors } from './checks.ts'

const username = process.env.E2E_USERNAME ?? ''
const password = process.env.E2E_PASSWORD ?? ''

// Signs in through the sign-in page, in the project's locale, and keeps the
// session for the tests of the pages.
setup('signs in', async ({ page }, info) => {
  expect(username && password, 'set E2E_USERNAME and E2E_PASSWORD to an account of the hub').toBeTruthy()
  let signedIn = false
  // Before the sign-in, the hub answers 401 to the app's first calls.
  const errors = watchErrors(page, () => signedIn)

  await page.goto('/')
  await expect(page.locator('html')).toHaveAttribute('lang', language(info))
  await expect(page.locator('button[type="submit"]')).toBeVisible()
  expect.soft(await page.evaluate(overflows, BOXES), 'sign-in page').toEqual([])
  await page.locator('input[autocomplete="username"]').fill(username)
  await page.locator('input[autocomplete="current-password"]').fill(password)
  signedIn = true
  await page.locator('button[type="submit"]').click()
  await expect(page.getByRole('navigation').first()).toBeVisible()
  await expect(page.locator('main').locator('h1, h2').first()).toBeVisible()
  expect(errors).toEqual([])

  await page.context().storageState({ path: info.project.metadata.session as string })
})
