import { HealthzResponseSchema, ReadyzUnavailableResponseSchema } from '@authbase/contracts';
import { describe, expect, it } from 'vitest';

import { createTestApp } from './helpers.js';

describe('health routes', () => {
  it('returns process liveness from GET /healthz', async () => {
    const app = createTestApp({});
    const response = await app.request('/healthz');
    expect(response.status).toBe(200);
    const body: unknown = await response.json();
    const parsed = HealthzResponseSchema.parse(body);
    expect(parsed.service).toBe('idp-api');
    expect(parsed.uptimeSec).toBeGreaterThanOrEqual(1);
    expect(response.headers.get('x-request-id')).toMatch(
      /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i,
    );
    expect(response.headers.get('x-content-type-options')).toBe('nosniff');
    expect(response.headers.get('x-frame-options')).toBe('DENY');
  });

  it('returns 200 from GET /readyz when every probe is ok', async () => {
    const app = createTestApp({});
    const response = await app.request('/readyz');
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({
      status: 'ready',
      checks: { postgres: 'ok', redis: 'ok', jwks: 'ok' },
    });
  });

  it('returns 503 from GET /readyz with safe diagnostics when a probe fails', async () => {
    const app = createTestApp({
      readiness: {
        ok: false,
        body: {
          status: 'not_ready',
          checks: { postgres: 'error', redis: 'ok', jwks: 'error' },
        },
      },
    });
    const response = await app.request('/readyz');
    expect(response.status).toBe(503);
    const body: unknown = await response.json();
    expect(ReadyzUnavailableResponseSchema.parse(body)).toEqual({
      status: 'not_ready',
      checks: { postgres: 'error', redis: 'ok', jwks: 'error' },
    });
    expect(JSON.stringify(body)).not.toContain('password');
  });
});
