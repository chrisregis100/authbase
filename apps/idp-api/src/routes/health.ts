import {
  HealthzResponseSchema,
  ReadyzResponseSchema,
  ReadyzUnavailableResponseSchema,
} from '@authbase/contracts';
import type { Hono } from 'hono';

import type { AppEnv } from '../context.js';
import type { ReadinessResult } from '../services/readiness.js';
import { SERVICE_NAME, SERVICE_VERSION } from '../version.js';

export interface HealthRouteOptions {
  readonly startedAtMs: number;
  readonly checkReadiness: () => Promise<ReadinessResult>;
}

export function registerHealthRoutes(app: Hono<AppEnv>, options: HealthRouteOptions): void {
  app.get('/healthz', (c) => {
    const body = HealthzResponseSchema.parse({
      status: 'ok',
      service: SERVICE_NAME,
      version: SERVICE_VERSION,
      uptimeSec: Math.max(0, (Date.now() - options.startedAtMs) / 1000),
    });
    return c.json(body, 200);
  });

  app.get('/readyz', async (c) => {
    const result = await options.checkReadiness();
    if (result.ok) {
      return c.json(ReadyzResponseSchema.parse(result.body), 200);
    }
    return c.json(ReadyzUnavailableResponseSchema.parse(result.body), 503);
  });
}
