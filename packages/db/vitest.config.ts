import base from '@authbase/config/vitest';
import { configDefaults, defineConfig, mergeConfig } from 'vitest/config';

// Unit tests only. The `test` Turborepo task is cached and must not depend on
// the local stack: integration tests run with `test:integration`.
export default mergeConfig(
  base,
  defineConfig({
    test: {
      exclude: [...configDefaults.exclude, 'test/integration/**'],
    },
  }),
);
