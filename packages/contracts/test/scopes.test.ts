import { describe, expect, it } from 'vitest';

import {
  AccessTokenClaimsSchema,
  claimsForScopes,
  IdTokenClaimsSchema,
  InteractionConsentRequestSchema,
  JWT_TYP,
  parseScopeParameter,
  SCOPE_CLAIMS,
  SCOPES,
  ScopeSetSchema,
  UserInfoClaimsSchema,
} from '../src/index.js';
import { USER_ID } from './fixtures.js';

describe('scopes and claims (specification, section 3.3)', () => {
  it('supports exactly the scopes of the specification', () => {
    expect(SCOPES).toEqual(['openid', 'profile', 'email', 'offline_access']);
  });

  it('maps each scope to its claims', () => {
    expect(SCOPE_CLAIMS).toEqual({
      openid: ['sub'],
      profile: ['name', 'picture', 'updated_at'],
      email: ['email', 'email_verified'],
      offline_access: [],
    });
  });

  it('releases only the claims of the granted scopes', () => {
    expect(claimsForScopes(['openid'])).toEqual(['sub']);
    expect(claimsForScopes(['openid', 'email'])).toEqual(['sub', 'email', 'email_verified']);
    expect(claimsForScopes(['email', 'openid', 'profile', 'offline_access'])).toEqual([
      'sub',
      'name',
      'picture',
      'updated_at',
      'email',
      'email_verified',
    ]);
    expect(claimsForScopes([])).toEqual([]);
  });

  it('never exposes the platform role or internal account state as a claim', () => {
    const claims: string[] = Object.values(SCOPE_CLAIMS).flat();
    const schemaKeys = [
      ...Object.keys(IdTokenClaimsSchema.shape),
      ...Object.keys(UserInfoClaimsSchema.shape),
      ...Object.keys(AccessTokenClaimsSchema.shape),
    ];
    for (const name of ['role', 'roles', 'status', 'password_hash', 'mfa_enabled', 'is_admin']) {
      expect(claims, name).not.toContain(name);
      expect(schemaKeys, name).not.toContain(name);
    }
  });

  it('requires openid and forbids duplicates or unknown scopes', () => {
    expect(ScopeSetSchema.safeParse(['openid', 'profile']).success).toBe(true);
    expect(ScopeSetSchema.safeParse([]).success).toBe(false);
    expect(ScopeSetSchema.safeParse(['profile', 'email']).success).toBe(false);
    expect(ScopeSetSchema.safeParse(['openid', 'openid']).success).toBe(false);
    expect(ScopeSetSchema.safeParse(['openid', 'admin']).success).toBe(false);
    expect(ScopeSetSchema.safeParse('openid profile').success).toBe(false);
    expect(
      InteractionConsentRequestSchema.safeParse({ approvedScopes: ['openid', 'phone'] }).success,
    ).toBe(false);
  });

  it('splits the space-delimited scope parameter', () => {
    expect(parseScopeParameter('openid profile  email')).toEqual(['openid', 'profile', 'email']);
    expect(parseScopeParameter('')).toEqual([]);
  });
});

describe('token claims (specification, section 3.2)', () => {
  const now = 1_798_192_800;

  it('uses the typ header of each token', () => {
    expect(JWT_TYP).toEqual({ idToken: 'JWT', accessToken: 'at+jwt', logoutToken: 'logout+jwt' });
  });

  it('describes the id_token', () => {
    const claims = {
      iss: 'https://auth.example.com',
      sub: USER_ID,
      aud: 'demo-app-1',
      exp: now + 300,
      iat: now,
      auth_time: now - 60,
      sid: USER_ID,
      nonce: 'n-0S6_WzA2Mj',
      amr: ['pwd'],
      email: 'ada@example.com',
      email_verified: true,
    };
    expect(IdTokenClaimsSchema.parse(claims)).toEqual(claims);
    const { sid: _sid, ...withoutSid } = claims;
    expect(IdTokenClaimsSchema.safeParse(withoutSid).success).toBe(false);
    expect(IdTokenClaimsSchema.safeParse({ ...claims, amr: ['sms'] }).success).toBe(false);
  });

  const accessTokenClaims = {
    iss: 'https://auth.example.com',
    sub: USER_ID,
    aud: 'https://auth.example.com/oauth/userinfo',
    client_id: 'demo-app-1',
    exp: now + 300,
    iat: now,
    nbf: now,
    jti: 'engine-generated-id',
    scope: 'openid profile',
    sid: USER_ID,
    amr: ['pwd', 'otp'],
  };

  it('describes the access token', () => {
    expect(AccessTokenClaimsSchema.parse(accessTokenClaims)).toEqual(accessTokenClaims);
  });

  it.each(['iss', 'sub', 'aud', 'client_id', 'exp', 'iat', 'nbf', 'jti', 'scope', 'sid', 'amr'])(
    'requires the claim %s in the access token',
    (claim) => {
      const claims = Object.fromEntries(
        Object.entries(accessTokenClaims).filter(([name]) => name !== claim),
      );
      expect(AccessTokenClaimsSchema.safeParse(claims).success).toBe(false);
    },
  );

  it('takes a single string as audience of the access token, never a list (ADR-0004, E6)', () => {
    const userinfo = accessTokenClaims.aud;
    expect(AccessTokenClaimsSchema.parse(accessTokenClaims).aud).toBe(userinfo);
    for (const aud of [[userinfo], ['demo-app-1', userinfo], [], '', null, 42, { userinfo }]) {
      expect(AccessTokenClaimsSchema.safeParse({ ...accessTokenClaims, aud }).success).toBe(false);
    }
  });

  it('accepts the opaque jti of the OIDC engine in the access token', () => {
    expect(AccessTokenClaimsSchema.parse({ ...accessTokenClaims, jti: USER_ID }).jti).toBe(USER_ID);
    expect(AccessTokenClaimsSchema.safeParse({ ...accessTokenClaims, jti: '' }).success).toBe(
      false,
    );
  });
});
