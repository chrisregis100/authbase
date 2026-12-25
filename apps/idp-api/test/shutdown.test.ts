import { describe, expect, it, vi } from 'vitest';

import { shutdownGracefully } from '../src/shutdown.js';

describe('shutdownGracefully', () => {
  it('closes the HTTP server, database pool and Redis client', async () => {
    const closeServer = vi.fn((callback: (error?: Error) => void) => {
      callback();
    });
    const databaseClose = vi.fn().mockResolvedValue(undefined);
    const redisQuit = vi.fn().mockResolvedValue('OK');

    await shutdownGracefully({
      server: { close: closeServer } as never,
      database: { close: databaseClose } as never,
      redis: { status: 'ready', quit: redisQuit, disconnect: vi.fn() } as never,
      logger: { info: vi.fn(), error: vi.fn() } as never,
    });

    expect(closeServer).toHaveBeenCalledOnce();
    expect(databaseClose).toHaveBeenCalledOnce();
    expect(redisQuit).toHaveBeenCalledOnce();
  });
});
