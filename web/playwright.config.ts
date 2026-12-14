import { defineConfig, devices } from '@playwright/test'

// End-to-end tests of the UI against a running hinoko: the smoke test's stack
// in CI (.github/smoke/smoke.sh), the development stack by default. They sign
// in with an existing account.
//
//   E2E_URL                      the UI's address, http://localhost:5173 by default
//   E2E_USERNAME, E2E_PASSWORD   the account
//
//   npx playwright install chromium   # once
//   npm run test:e2e
const LOCALES = { de: 'de-DE', ja: 'ja-JP' }

export default defineConfig({
  testDir: 'e2e',
  fullyParallel: true,
  forbidOnly: !!process.env.CI,
  reporter: process.env.CI ? [['github'], ['list'], ['html', { open: 'never' }]] : 'list',
  use: {
    baseURL: process.env.E2E_URL ?? 'http://localhost:5173',
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
  },
  // A long-text locale and a CJK one (AGENTS.md, Translations). Each signs
  // in once (sign-in.setup.ts), then opens every page with that session.
  projects: Object.entries(LOCALES).flatMap(([name, locale]) => {
    const session = `e2e/.auth/${name}.json`
    const use = { ...devices['Desktop Chrome'], locale }
    return [
      { name: `${name} sign-in`, testMatch: /\.setup\.ts$/, use, metadata: { session } },
      { name, dependencies: [`${name} sign-in`], use: { ...use, storageState: session } },
    ]
  }),
})
