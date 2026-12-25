import { serve } from '@hono/node-server';
import { describe, expect, it } from 'vitest';

import { createTestApp, loadTestEnv } from './helpers.js';

async function withServer(
  app: ReturnType<typeof createTestApp>,
  run: (origin: string) => Promise<void>,
): Promise<void> {
  const server = serve({ fetch: app.fetch, hostname: '127.0.0.1', port: 0 });
  await new Promise<void>((resolve) => {
    server.once('listening', () => {
      resolve();
    });
  });
  const address = server.address();
  if (address === null || typeof address === 'string') {
    server.close();
    throw new Error('expected TCP address');
  }
  try {
    await run(`http://127.0.0.1:${address.port}`);
  } finally {
    await new Promise<void>((resolve, reject) => {
      server.close((error) => {
        if (error !== undefined) {
          reject(error);
          return;
        }
        resolve();
      });
    });
  }
}

describe('SEC-16 over a real TCP connection', () => {
  it('does not resolve X-Forwarded-For from an untrusted peer', async () => {
    const app = createTestApp({
      env: loadTestEnv({
        TRUST_PROXY: 'true',
        TRUSTED_PROXY_PEERS: '192.0.2.50',
      }),
    });
    // Real TCP peer comes from the Node connection, not a stub.
    app.get('/__test/client', (c) =>
      c.json({ clientIp: c.get('clientIp'), tcpPeer: c.get('tcpPeer') }),
    );

    await withServer(app, async (origin) => {
      const response = await fetch(`${origin}/__test/client`, {
        headers: { 'X-Forwarded-For': '1.2.3.4' },
      });
      const body = (await response.json()) as { clientIp: string; tcpPeer: string };
      expect(body.clientIp).not.toBe('1.2.3.4');
      expect(body.clientIp).toBe(body.tcpPeer);
      expect(['127.0.0.1', '::1', '::ffff:127.0.0.1']).toContain(body.tcpPeer);
    });
  });

  it('resolves X-Forwarded-For from a trusted peer', async () => {
    const app = createTestApp({
      env: loadTestEnv({
        TRUST_PROXY: 'true',
        TRUSTED_PROXY_PEERS: '127.0.0.1, ::1',
      }),
    });
    app.get('/__test/client', (c) => c.json({ clientIp: c.get('clientIp') }));

    await withServer(app, async (origin) => {
      const response = await fetch(`${origin}/__test/client`, {
        headers: { 'X-Forwarded-For': '1.2.3.4' },
      });
      expect(await response.json()).toEqual({ clientIp: '1.2.3.4' });
    });
  });
});
