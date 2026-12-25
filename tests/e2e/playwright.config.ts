import { defineConfig, devices } from '@playwright/test';

const origin = process.env.AUTHBASE_E2E_ORIGIN ?? 'http://localhost:3000';

export default defineConfig({
  testDir: './tests',
  fullyParallel: false,
  workers: 1,
  retries: 0,
  timeout: 90_000,
  expect: { timeout: 15_000 },
  reporter: process.env.CI === 'true' ? [['github'], ['list']] : [['list']],
  globalSetup: './src/global-setup.ts',
  use: {
    baseURL: origin,
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
    video: 'off',
  },
  projects: [{ name: 'chromium', use: { ...devices['Desktop Chrome'] } }],
});
