import { defineConfig } from '@playwright/test'

// Runs against a real backend: start PostgreSQL, Redis, the API and `npm run preview` first.
export default defineConfig({
  testDir: 'e2e',
  timeout: 30_000,
  // The tests change the same alerts, so they run one at a time.
  workers: 1,
  use: {
    baseURL: process.env.E2E_BASE_URL ?? 'http://localhost:4173',
    locale: 'zh-TW',
    timezoneId: 'Asia/Taipei',
    trace: 'retain-on-failure',
    // Without a UTF-8 locale, Chromium on Linux drops Chinese download names.
    launchOptions: { env: { ...process.env, LC_ALL: 'C.UTF-8' } as Record<string, string> },
  },
})
