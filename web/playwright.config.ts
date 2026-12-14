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
  // A long-text locale and a CJK one (AGENTS.md, Translations).
  projects: [
    { name: 'de', use: { ...devices['Desktop Chrome'], locale: 'de-DE' } },
    { name: 'ja', use: { ...devices['Desktop Chrome'], locale: 'ja-JP' } },
  ],
})
