import { type Page, expect, test } from '@playwright/test'

// The star field behind the page header: animated by a GPU, still when the processor draws it, where it would keep the
// rest of the page waiting.

/** Opens a page in a browser that says `renderer` draws, and gives the number of images the star field drew so far. */
async function open(page: Page, renderer: string) {
  await page.addInitScript((name) => {
    const { getParameter, drawArrays } = WebGL2RenderingContext.prototype
    const UNMASKED_RENDERER_WEBGL = 0x9246
    WebGL2RenderingContext.prototype.getParameter = function (parameter) {
      return parameter === UNMASKED_RENDERER_WEBGL ? name : getParameter.call(this, parameter)
    }
    WebGL2RenderingContext.prototype.drawArrays = function (...args) {
      document.documentElement.dataset.drawn = String(Number(document.documentElement.dataset.drawn ?? 0) + 1)
      drawArrays.apply(this, args)
    }
  }, renderer)
  await page.goto('/profil')
  const drawn = async () => Number((await page.locator('html').getAttribute('data-drawn')) ?? 0)
  await expect.poll(drawn).toBeGreaterThan(0)
  await expect(page.locator('main').locator('h1').first()).toBeVisible()
  return drawn
}

test('the star field without a GPU', async ({ page }) => {
  const drawn = await open(page, 'ANGLE (Google, Vulkan 1.3.0 (SwiftShader Device (Subzero) (0x0000C0DE)), SwiftShader driver)')
  const before = await drawn()
  await page.waitForTimeout(1000)
  expect(await drawn()).toBe(before)
})

test('the star field with a GPU', async ({ page }) => {
  const drawn = await open(page, 'ANGLE (Intel, Mesa Intel(R) UHD Graphics 620 (KBL GT2), OpenGL 4.6)')
  const before = await drawn()
  await expect.poll(drawn).toBeGreaterThan(before)
})
