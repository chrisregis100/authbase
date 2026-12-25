import { beforeAll } from 'vitest';

import { loadConformanceConfig } from '../src/config.js';
import { waitForIdp } from '../src/idp.js';

const config = loadConformanceConfig();

beforeAll(async () => {
  if (!config.enabled) {
    return;
  }
  await waitForIdp(config.idpOrigin);
});
