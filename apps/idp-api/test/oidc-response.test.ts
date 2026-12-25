import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { describe, expect, it } from 'vitest';

import { applyOauthSecurityHeaders, holdServerResponse } from '../src/oidc/oauth-response.js';

describe('held OAuth responses', () => {
  it('rewrites Set-Cookie and applies SEC-07 headers before the client sees them', async () => {
    const server = createServer((_req: IncomingMessage, res: ServerResponse) => {
      void (async () => {
        const held = holdServerResponse(res);
        res.statusCode = 303;
        res.setHeader('location', '/login?interaction=uid-1');
        res.setHeader('set-cookie', [
          '__Host-authbase_interaction=uid-1; Path=/; HttpOnly; Secure',
          '__Host-authbase_sid=engine-minted; Path=/; HttpOnly; Secure',
        ]);
        res.end();
        await held.finished;
        res.setHeader('set-cookie', [
          '__Host-authbase_interaction=uid-1; Path=/; HttpOnly; Secure',
        ]);
        applyOauthSecurityHeaders(res, { isProduction: false, requestProto: 'https' });
        await held.flush();
      })();
    });
    await new Promise<void>((resolve) => {
      server.listen(0, '127.0.0.1', resolve);
    });
    const address = server.address();
    if (address === null || typeof address === 'string') {
      server.close();
      throw new Error('expected TCP address');
    }
    try {
      const response = await fetch(`http://127.0.0.1:${address.port}/oauth/authorize`, {
        redirect: 'manual',
      });
      expect(response.status).toBe(303);
      expect(response.headers.getSetCookie()).toEqual([
        '__Host-authbase_interaction=uid-1; Path=/; HttpOnly; Secure',
      ]);
      expect(response.headers.get('x-frame-options')).toBe('DENY');
      expect(response.headers.get('cache-control')).toBe('no-store');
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
  });
});
