import { describe, expect, it, vi } from 'vitest';

import { checkReadiness } from '../src/services/readiness.js';

describe('checkReadiness', () => {
  it('reports not_ready when postgres fails', async () => {
    const result = await checkReadiness({
      db: {
        execute: vi.fn().mockRejectedValue(new Error('db down')),
      } as never,
      redis: {
        status: 'ready',
        ping: vi.fn().mockResolvedValue('PONG'),
        connect: vi.fn(),
      } as never,
      masterKeys: new Map([[1, new Uint8Array(32)]]),
      activeEncryptionKeyVersion: 1,
    });
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.body.checks.postgres).toBe('error');
      expect(result.body.checks.redis).toBe('ok');
    }
  });

  it('reports not_ready when redis fails', async () => {
    const result = await checkReadiness({
      db: {
        execute: vi.fn().mockResolvedValue([]),
      } as never,
      redis: {
        status: 'ready',
        ping: vi.fn().mockRejectedValue(new Error('redis down')),
        connect: vi.fn(),
      } as never,
      masterKeys: new Map([[1, new Uint8Array(32)]]),
      activeEncryptionKeyVersion: 1,
    });
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.body.checks.redis).toBe('error');
      expect(result.body.checks.postgres).toBe('ok');
    }
  });
});
