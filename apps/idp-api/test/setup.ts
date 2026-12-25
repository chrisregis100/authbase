import { afterEach } from 'vitest';

import { closeTrackedTestResources } from './helpers.js';

afterEach(async () => {
  await closeTrackedTestResources();
});
