import { type Page, type TestInfo, expect } from '@playwright/test'

/** Elements whose text should never spill out of their box. */
export const BOXES = 'button, label, th, h1, h2, h3, [role="tab"], [role="menuitem"]'

/**
 * What sticks out sideways: the page past the window, content past the right edge of `main` (which clips it), or a
 * text past its box. Content in a box that scrolls or clips on purpose, such as text cut with an ellipsis, is left alone.
 */
export function overflows(boxes: string) {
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

/** The language of the project's locale, as `<html lang>` should say. */
export const language = (info: TestInfo) => (info.project.use.locale ?? '').split('-')[0]

/** The errors of the page from now on: console errors once `from()` says so, uncaught exceptions always. */
export function watchErrors(page: Page, from = () => true) {
  const errors: string[] = []
  const where = () => new URL(page.url()).pathname
  page.on('console', (message) => {
    if (from() && message.type() === 'error') errors.push(`${where()}: ${message.text()}`)
  })
  page.on('pageerror', (error) => errors.push(`${where()}: ${error.message}`))
  return errors
}

/** Opens `path` and checks it once loaded: its language, no overflow, no error. */
export async function checkPage(page: Page, info: TestInfo, path: string) {
  const errors = watchErrors(page)
  await page.goto(path)
  // Every page has a heading once its data is there.
  await expect(page.locator('main').locator('h1, h2').first()).toBeVisible()
  await page.waitForLoadState('networkidle')
  await expect(page.locator('html')).toHaveAttribute('lang', language(info))
  expect.soft(await page.evaluate(overflows, BOXES)).toEqual([])
  expect(errors).toEqual([])
}
