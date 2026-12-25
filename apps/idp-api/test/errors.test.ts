import { ApiErrorSchema } from '@authbase/contracts';
import { describe, expect, it } from 'vitest';

import { isValidRequestId, resolveRequestId } from '../src/middleware/request-id.js';
import { createTestApp } from './helpers.js';

describe('error envelope', () => {
  it('returns the contracts error envelope for unknown routes without internals', async () => {
    const app = createTestApp({});
    const response = await app.request('/does-not-exist');
    expect(response.status).toBe(404);
    const body: unknown = await response.json();
    const parsed = ApiErrorSchema.parse(body);
    expect(parsed.requestId.length).toBeGreaterThan(0);
    expect(parsed.message).toBe('Ressource introuvable.');
    expect(JSON.stringify(body)).not.toContain('stack');
  });

  it('returns INTERNAL_ERROR without a stack trace when a handler throws', async () => {
    const app = createTestApp({});
    app.get('/__test/boom', () => {
      throw new Error('secret-stack-detail');
    });
    const response = await app.request('/__test/boom');
    expect(response.status).toBe(500);
    const body: unknown = await response.json();
    const parsed = ApiErrorSchema.parse(body);
    expect(parsed.code).toBe('INTERNAL_ERROR');
    expect(JSON.stringify(body)).not.toContain('secret-stack-detail');
    expect(JSON.stringify(body)).not.toContain('stack');
  });

  it('propagates a valid incoming X-Request-Id and replaces an invalid one', async () => {
    const app = createTestApp({});
    const incoming = '019b54a8-2c3d-7e10-9a4b-8f12c3d4e5f6';
    const kept = await app.request('/healthz', { headers: { 'X-Request-Id': incoming } });
    expect(kept.headers.get('x-request-id')).toBe(incoming);

    const replaced = await app.request('/healthz', {
      headers: { 'X-Request-Id': 'not-a-uuid' },
    });
    expect(replaced.headers.get('x-request-id')).not.toBe('not-a-uuid');
    expect(replaced.headers.get('x-request-id')).toMatch(
      /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i,
    );
  });

  it('rejects request IDs that contain control characters', () => {
    expect(isValidRequestId('not-a-uuid\ninjected')).toBe(false);
    expect(resolveRequestId('not-a-uuid\ninjected')).not.toBe('not-a-uuid\ninjected');
  });
});
