import { generateSigningKey } from '@authbase/crypto';
import { createPrivateKey, sign } from 'node:crypto';
import { describe, expect, it } from 'vitest';

import { readBearerToken } from '../src/oidc/bearer.js';
import { clientIdFromTokenRequest, normalizeClientAuth } from '../src/oidc/client-auth.js';
import type { LoadedSigningKey } from '../src/oidc/jwks.js';
import { verifyAccessTokenJwt, verifyIdTokenHint } from '../src/oidc/jwt-verify.js';

const ISSUER = 'https://auth.authbase.local';
const AUDIENCE = `${ISSUER}/oauth/userinfo`;

describe('OIDC token helpers', () => {
  it('reads a bearer token only from a well-formed Authorization header', () => {
    expect(readBearerToken('Bearer abc.def.ghi')).toBe('abc.def.ghi');
    expect(readBearerToken('Basic abc')).toBeUndefined();
    expect(readBearerToken(undefined)).toBeUndefined();
  });

  it('rewrites client_secret_post onto HTTP Basic', () => {
    const rewritten = normalizeClientAuth({
      body: 'grant_type=authorization_code&client_id=demo-app-1&client_secret=local-fixture-secret',
      authorization: undefined,
    });
    expect(rewritten.authorization?.startsWith('Basic ')).toBe(true);
    expect(rewritten.body).not.toContain('client_secret');
    expect(
      clientIdFromTokenRequest({
        body: rewritten.body,
        authorization: rewritten.authorization,
      }),
    ).toBe('demo-app-1');
  });

  it('accepts a valid access token and rejects alg none, wrong aud, and a list aud', async () => {
    const generated = await generateSigningKey('RS256', { rsaModulusLength: 2048 });
    const keys: LoadedSigningKey[] = [
      {
        kid: generated.kid,
        status: 'active',
        privateJwk: JSON.parse(generated.serializedPrivateJwk) as LoadedSigningKey['privateJwk'],
        publicJwk: generated.publicJwk,
      },
    ];
    const now = Math.floor(Date.now() / 1000);
    const claims = {
      iss: ISSUER,
      sub: '01936b1e-7c2a-7d3e-8f10-1234567890ab',
      aud: AUDIENCE,
      client_id: 'demo-app-1',
      exp: now + 900,
      iat: now,
      nbf: now,
      jti: 'opaque-access-token-id',
      scope: 'openid profile',
      sid: '01936b1e-7c2a-7d3e-8f10-1234567890ac',
      amr: ['pwd'],
    };
    const token = signJwt(generated.serializedPrivateJwk, generated.kid, 'at+jwt', claims);
    expect(
      verifyAccessTokenJwt({ token, keys, issuer: ISSUER, audience: AUDIENCE, nowSec: now }).ok,
    ).toBe(true);

    const none = `${Buffer.from(JSON.stringify({ alg: 'none', typ: 'at+jwt', kid: generated.kid })).toString('base64url')}.${Buffer.from(JSON.stringify(claims)).toString('base64url')}.`;
    expect(
      verifyAccessTokenJwt({ token: none, keys, issuer: ISSUER, audience: AUDIENCE, nowSec: now })
        .ok,
    ).toBe(false);

    const wrongAud = signJwt(generated.serializedPrivateJwk, generated.kid, 'at+jwt', {
      ...claims,
      aud: 'https://evil.example/oauth/userinfo',
    });
    expect(
      verifyAccessTokenJwt({
        token: wrongAud,
        keys,
        issuer: ISSUER,
        audience: AUDIENCE,
        nowSec: now,
      }).ok,
    ).toBe(false);

    const listAud = signJwt(generated.serializedPrivateJwk, generated.kid, 'at+jwt', {
      ...claims,
      aud: [AUDIENCE],
    });
    expect(
      verifyAccessTokenJwt({
        token: listAud,
        keys,
        issuer: ISSUER,
        audience: AUDIENCE,
        nowSec: now,
      }).ok,
    ).toBe(false);

    const expired = signJwt(generated.serializedPrivateJwk, generated.kid, 'at+jwt', {
      ...claims,
      exp: now - 1,
    });
    expect(
      verifyAccessTokenJwt({
        token: expired,
        keys,
        issuer: ISSUER,
        audience: AUDIENCE,
        nowSec: now,
      }).ok,
    ).toBe(false);
  });

  it('accepts an expired id_token_hint with a valid signature', async () => {
    const generated = await generateSigningKey('RS256', { rsaModulusLength: 2048 });
    const keys: LoadedSigningKey[] = [
      {
        kid: generated.kid,
        status: 'verify_only',
        privateJwk: JSON.parse(generated.serializedPrivateJwk) as LoadedSigningKey['privateJwk'],
        publicJwk: generated.publicJwk,
      },
    ];
    const now = Math.floor(Date.now() / 1000);
    const token = signJwt(generated.serializedPrivateJwk, generated.kid, 'JWT', {
      iss: ISSUER,
      sub: '01936b1e-7c2a-7d3e-8f10-1234567890ab',
      aud: 'demo-app-1',
      exp: now - 10,
      iat: now - 910,
      sid: '01936b1e-7c2a-7d3e-8f10-1234567890ac',
    });
    const verified = verifyIdTokenHint({ token, keys, issuer: ISSUER, nowSec: now });
    expect(verified.ok).toBe(true);
    if (verified.ok) {
      expect(verified.value.expired).toBe(true);
      expect(verified.value.clientId).toBe('demo-app-1');
    }
  });
});

function signJwt(
  serializedPrivateJwk: string,
  kid: string,
  typ: string,
  payload: Record<string, unknown>,
): string {
  const header = Buffer.from(JSON.stringify({ alg: 'RS256', typ, kid })).toString('base64url');
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const signingInput = `${header}.${body}`;
  const key = createPrivateKey({
    key: JSON.parse(serializedPrivateJwk) as Record<string, unknown>,
    format: 'jwk',
  });
  const signature = sign('RSA-SHA256', Buffer.from(signingInput), key).toString('base64url');
  return `${signingInput}.${signature}`;
}
