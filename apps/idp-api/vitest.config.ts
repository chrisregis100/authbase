import base from '@authbase/config/vitest';
import { defineConfig, mergeConfig } from 'vitest/config';

export default mergeConfig(
  base,
  defineConfig({
    test: {
      setupFiles: ['./test/setup.ts'],
      // Auth and account integration tests share one Postgres database.
      fileParallelism: false,
    },
  }),
);
