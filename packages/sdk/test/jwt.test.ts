import { afterEach, describe, expect, it } from 'vitest';

import { createAuthBaseClient } from '../src/index.js';
import { SignJWT } from 'jose';

import { CLIENT_ID, clientConfig, startMockOp, USER_SUB } from './helpers.js';
import type { MockOp } from './helpers.js';

function unsignedToken(header: Record<string, unknown>, payload: Record<string, unknown>): string {
  const encode = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url');
  return `${encode(header)}.${encode(payload)}.`;
}

describe('JWT verification', () => {
  let op: MockOp | undefined;

  afterEach(async () => {
    await op?.close();
    op = undefined;
  });

  it('verifies a valid ID token and access token', async () => {
    op = await startMockOp();
    const client = createAuthBaseClient(clientConfig(op));
    const idToken = await op.signIdToken({ nonce: 'expected-nonce' });
    const claims = await client.verifyIdToken(idToken, { expectedNonce: 'expected-nonce' });
    expect(claims.sub).toBe(USER_SUB);
    expect(claims.email).toBe('jane@example.test');

    const accessToken = await op.signAccessToken();
    const verified = await client.verifyAccessToken(accessToken, { requiredScopes: ['openid'] });
    expect(verified.clientId).toBe(CLIENT_ID);
    expect(verified.scopes).toContain('openid');
  });

  it('rejects a bad nonce, wrong issuer, wrong audience and expired ID token', async () => {
    op = await startMockOp();
    const client = createAuthBaseClient(clientConfig(op));
    const now = Math.floor(Date.now() / 1000);

    await expect(
      client.verifyIdToken(await op.signIdToken({ nonce: 'other' }), { expectedNonce: 'expected' }),
    ).rejects.toMatchObject({ code: 'INVALID_NONCE' });

    await expect(
      client.verifyIdToken(await op.signIdToken({ iss: 'https://evil.example' })),
    ).rejects.toMatchObject({ code: 'INVALID_ID_TOKEN' });

    await expect(
      client.verifyIdToken(await op.signIdToken({ aud: 'ab_cli_someoneelse00000001' })),
    ).rejects.toMatchObject({ code: 'INVALID_ID_TOKEN' });

    await expect(
      client.verifyIdToken(await op.signIdToken({ exp: now - 120, iat: now - 180 })),
    ).rejects.toMatchObject({ code: 'INVALID_ID_TOKEN' });
  });

  it('requires azp when the ID token has multiple audiences', async () => {
    op = await startMockOp();
    const client = createAuthBaseClient(clientConfig(op));
    const now = Math.floor(Date.now() / 1000);
    const missingAzp = await new SignJWT({
      sid: '0193f0c2-7c3a-7b1e-8f2a-abcdef123456',
      auth_time: now,
      nonce: 'nonce-1',
    })
      .setProtectedHeader({ alg: 'RS256', kid: op.kid, typ: 'JWT' })
      .setIssuer(op.issuer)
      .setSubject(USER_SUB)
      .setAudience([CLIENT_ID, 'another-audience'])
      .setIssuedAt(now)
      .setExpirationTime(now + 900)
      .sign(op.privateKey);
    await expect(client.verifyIdToken(missingAzp)).rejects.toMatchObject({
      code: 'INVALID_ID_TOKEN',
    });
  });

  it('rejects alg none and a tampered signature', async () => {
    op = await startMockOp();
    const client = createAuthBaseClient(clientConfig(op));
    const now = Math.floor(Date.now() / 1000);
    const noneToken = unsignedToken(
      { alg: 'none', typ: 'JWT' },
      {
        iss: op.issuer,
        sub: USER_SUB,
        aud: CLIENT_ID,
        exp: now + 900,
        iat: now,
        auth_time: now,
        sid: 'sid',
      },
    );
    await expect(client.verifyIdToken(noneToken)).rejects.toMatchObject({
      code: 'INVALID_ID_TOKEN',
    });

    const valid = await op.signIdToken();
    const tampered = `${valid.slice(0, -2)}aa`;
    await expect(client.verifyIdToken(tampered)).rejects.toMatchObject({
      code: 'INVALID_ID_TOKEN',
    });
  });

  it('rejects an access token with the wrong client_id, audience, nbf or typ', async () => {
    op = await startMockOp();
    const client = createAuthBaseClient(clientConfig(op));
    const now = Math.floor(Date.now() / 1000);

    await expect(
      client.verifyAccessToken(
        await op.signAccessToken({ client_id: 'ab_cli_otherclient0000001' }),
      ),
    ).rejects.toMatchObject({ code: 'INVALID_ACCESS_TOKEN' });

    await expect(
      client.verifyAccessToken(await op.signAccessToken({ aud: `${op.issuer}/other` })),
    ).rejects.toMatchObject({ code: 'INVALID_ACCESS_TOKEN' });

    await expect(
      client.verifyAccessToken(await op.signAccessToken({ nbf: now + 120, iat: now })),
    ).rejects.toMatchObject({ code: 'INVALID_ACCESS_TOKEN' });

    await expect(
      client.verifyAccessToken(await op.signAccessToken({}, { typ: 'JWT' })),
    ).rejects.toMatchObject({ code: 'INVALID_ACCESS_TOKEN' });

    await expect(
      client.verifyAccessToken(await op.signAccessToken({ exp: now - 120, iat: now - 180 })),
    ).rejects.toMatchObject({ code: 'INVALID_ACCESS_TOKEN' });
  });
});
