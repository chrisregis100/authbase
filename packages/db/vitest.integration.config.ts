import base from '@authbase/config/vitest';
import { defineConfig } from 'vitest/config';

// Runs against a real PostgreSQL 16 server (see test/integration/global-setup.ts).
// Test files share one database and empty it before each test, so they run serially.
export default defineConfig({
  ...base,
  test: {
    ...base.test,
    include: ['test/integration/**/*.test.ts'],
    globalSetup: ['test/integration/global-setup.ts'],
    fileParallelism: false,
    testTimeout: 20_000,
    hookTimeout: 60_000,
  },
});
