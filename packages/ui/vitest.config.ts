import base from '@authbase/config/vitest';
import react from '@vitejs/plugin-react';
import { defineConfig, mergeConfig } from 'vitest/config';

export default mergeConfig(
  base,
  defineConfig({
    plugins: [react()],
    test: {
      environment: 'jsdom',
      setupFiles: ['./test/setup.ts'],
      // Keep jsdom workers from starving other packages' tests on the shared CI runner.
      fileParallelism: false,
    },
  }),
);
