import { describe, expect, it } from 'vitest';
import type { z } from 'zod';

import {
  CreateClientRequestSchema,
  CreateClientResponseSchema,
  endpoints,
  GetInteractionResponseSchema,
  GetSessionResponseSchema,
  InteractionRedirectResponseSchema,
  isForbiddenAuditMetadataKey,
  LoginResponseSchema,
  OAuthClientSchema,
  ReadyzResponseSchema,
  ReadyzUnavailableResponseSchema,
  RevokeSessionsQuerySchema,
  RevokeSigningKeyRequestSchema,
  RotateClientSecretRequestSchema,
  RotateSigningKeyRequestSchema,
  SigningKeySchema,
  UpdateClientRequestSchema,
} from '../src/index.js';
import type { EndpointContract } from '../src/index.js';
import { CLIENT_UUID, SESSION_ID, USER_ID, validInputs } from './fixtures.js';

type Schema = z.core.$ZodType;

/** Property names of every object reachable from a schema. */
function propertyNames(schema: Schema, seen = new Set<Schema>()): string[] {
  if (seen.has(schema)) {
    return [];
  }
  seen.add(schema);
  const def = schema._zod.def as z.core.$ZodTypeDef & {
    shape?: Record<string, Schema>;
    element?: Schema;
    innerType?: Schema;
    options?: Schema[];
  };
  const nested = [
    ...Object.values(def.shape ?? {}),
    ...(def.options ?? []),
    ...[def.element, def.innerType].filter((child): child is Schema => child !== undefined),
  ];
  return [
    ...Object.keys(def.shape ?? {}),
    ...nested.flatMap((child) => propertyNames(child, seen)),
  ];
}

const now = '2026-12-25T10:00:00.000Z';
const user = {
  id: USER_ID,
  email: 'ada@example.com',
  name: 'Ada',
  avatarUrl: null,
  role: 'user',
  emailVerified: true,
  mfaEnabled: false,
};
const client = {
  id: CLIENT_UUID,
  clientId: 'ab_cli_0123456789abcdefghijklmn',
  name: 'Demo App 1',
  description: null,
  logoUrl: null,
  clientType: 'confidential',
  isFirstParty: false,
  redirectUris: ['https://app1.example.com/callback'],
  postLogoutRedirectUris: [],
  backchannelLogoutUri: null,
  allowedScopes: ['openid'],
  grantTypes: ['authorization_code'],
  requirePkce: true,
  requireConsent: true,
  status: 'active',
  createdBy: USER_ID,
  createdAt: now,
  updatedAt: now,
};

describe('responses never carry a stored secret', () => {
  /** The only credentials a response may return, each of them exactly once in its lifetime. */
  const ONE_TIME_SECRETS: Record<string, string[]> = {
    createClient: ['clientSecret'],
    rotateClientSecret: ['clientSecret'],
    getCsrfToken: ['csrfToken'],
  };
  const STORED_SECRETS = /hash|privatekey|encrypted|password|verifier/i;

  it.each(Object.entries(endpoints) as [string, EndpointContract][])(
    '%s exposes no secret property',
    (name, contract) => {
      const names = Object.values(contract.responses)
        .filter((schema) => schema !== null)
        .flatMap((schema) => propertyNames(schema));
      const allowed = ONE_TIME_SECRETS[name] ?? [];
      const secrets = names.filter(
        (property) =>
          !allowed.includes(property) &&
          (STORED_SECRETS.test(property) ||
            /token/i.test(property) ||
            isForbiddenAuditMetadataKey(property)),
      );
      expect(secrets).toEqual([]);
    },
  );

  it('describes a client and a signing key without their secret material', () => {
    const clientFields = Object.keys(OAuthClientSchema.shape);
    expect(clientFields.filter((field) => /secret|hash/i.test(field))).toEqual([]);
    const keyFields = Object.keys(SigningKeySchema.shape);
    expect(keyFields).toEqual([
      'id',
      'kid',
      'algorithm',
      'status',
      'thumbprint',
      'activatedAt',
      'expiresAt',
      'revokedAt',
      'createdAt',
    ]);
  });
});

describe('response shapes of the specification', () => {
  it('describes the session, authenticated or not', () => {
    expect(GetSessionResponseSchema.parse({ authenticated: false })).toEqual({
      authenticated: false,
    });
    const session = { id: SESSION_ID, amr: ['pwd'], authTime: now, expiresAt: now };
    expect(GetSessionResponseSchema.safeParse({ authenticated: true, user, session }).success).toBe(
      true,
    );
    expect(GetSessionResponseSchema.safeParse({ authenticated: true }).success).toBe(false);
    expect(
      GetSessionResponseSchema.safeParse({
        authenticated: true,
        user,
        session: { ...session, amr: [] },
      }).success,
    ).toBe(false);
  });

  it('describes both outcomes of a login', () => {
    expect(LoginResponseSchema.safeParse({ status: 'authenticated', user }).success).toBe(true);
    expect(
      LoginResponseSchema.safeParse({ status: 'mfa_required', mfaChallengeId: 'ch_1' }).success,
    ).toBe(true);
    expect(LoginResponseSchema.safeParse({ status: 'authenticated' }).success).toBe(false);
    expect(LoginResponseSchema.safeParse({ status: 'redirect', redirectTo: '/' }).success).toBe(
      false,
    );
  });

  it('only redirects an interaction to the same-origin resume path', () => {
    const redirect = (redirectTo: string) =>
      InteractionRedirectResponseSchema.safeParse({ status: 'redirect', redirectTo }).success;
    expect(redirect('/oauth/authorize/Xq3vJ8m2')).toBe(true);
    for (const target of [
      'https://evil.example/oauth/authorize/Xq3vJ8m2',
      '//evil.example/oauth/authorize/Xq3vJ8m2',
      '/oauth/authorize/Xq3vJ8m2?next=https://evil.example',
      '/oauth/authorize/../../account',
      'javascript:alert(1)',
      '/account',
      '',
    ]) {
      expect(redirect(target), target).toBe(false);
    }
  });

  it('describes an interaction', () => {
    const interaction = {
      uid: 'Xq3vJ8m2',
      prompt: { name: 'consent', reasons: ['consent_prompt'] },
      params: { scope: 'openid profile' },
      client: {
        clientId: 'demo-app-1',
        name: 'Demo App 1',
        description: null,
        logoUrl: null,
        domain: 'app1.example.com',
        isFirstParty: false,
      },
      requestedScopes: [
        { name: 'openid', label: 'Identité', description: '', alreadyGranted: true },
      ],
    };
    expect(GetInteractionResponseSchema.parse(interaction)).toEqual(interaction);
    expect(
      GetInteractionResponseSchema.safeParse({
        ...interaction,
        prompt: { name: 'select_account', reasons: [] },
      }).success,
    ).toBe(false);
  });

  it('reports readiness with the three probes', () => {
    const checks = { postgres: 'ok', redis: 'ok', jwks: 'ok' };
    expect(ReadyzResponseSchema.safeParse({ status: 'ready', checks }).success).toBe(true);
    expect(
      ReadyzResponseSchema.safeParse({ status: 'ready', checks: { ...checks, redis: 'error' } })
        .success,
    ).toBe(false);
    expect(
      ReadyzUnavailableResponseSchema.safeParse({
        status: 'not_ready',
        checks: { ...checks, redis: 'error' },
      }).success,
    ).toBe(true);
  });

  it('returns the client secret on creation only as an optional property', () => {
    expect(CreateClientResponseSchema.safeParse({ client }).success).toBe(true);
    expect(CreateClientResponseSchema.safeParse({ client, clientSecret: 'ab_sec_x' }).success).toBe(
      true,
    );
    expect(OAuthClientSchema.safeParse({ ...client, requirePkce: false }).success).toBe(false);
  });
});

describe('client and key administration rules', () => {
  const body = validInputs.createClient.body;

  it('applies the defaults of a new client', () => {
    expect(CreateClientRequestSchema.parse(body)).toMatchObject({
      isFirstParty: false,
      requireConsent: true,
      postLogoutRedirectUris: [],
    });
  });

  it('keeps consent mandatory for third-party clients (FR-OIDC-03)', () => {
    const create = (overrides: Record<string, unknown>) =>
      CreateClientRequestSchema.safeParse({ ...body, ...overrides }).success;
    expect(create({ requireConsent: false })).toBe(false);
    expect(create({ isFirstParty: false, requireConsent: false })).toBe(false);
    expect(create({ isFirstParty: true, requireConsent: false })).toBe(true);
    expect(
      UpdateClientRequestSchema.safeParse({ isFirstParty: false, requireConsent: false }).success,
    ).toBe(false);
  });

  it('accepts only the grant types and client types of Phase 1', () => {
    const create = (overrides: Record<string, unknown>) =>
      CreateClientRequestSchema.safeParse({ ...body, ...overrides }).success;
    expect(create({ grantTypes: ['authorization_code'] })).toBe(true);
    for (const grantTypes of [
      [],
      ['refresh_token'],
      ['authorization_code', 'implicit'],
      ['authorization_code', 'password'],
      ['authorization_code', 'client_credentials'],
      ['authorization_code', 'authorization_code'],
    ]) {
      expect(create({ grantTypes }), grantTypes.join()).toBe(false);
    }
    expect(create({ clientType: 'public' })).toBe(true);
    expect(create({ clientType: 'native' })).toBe(false);
    expect(create({ allowedScopes: ['profile'] })).toBe(false);
  });

  it('allows no grace period on secret rotation in Phase 1', () => {
    expect(RotateClientSecretRequestSchema.parse({})).toEqual({});
    expect(RotateClientSecretRequestSchema.safeParse({ gracePeriodHours: 0 }).success).toBe(true);
    for (const gracePeriodHours of [1, 24, -1, 0.5, '0']) {
      expect(
        RotateClientSecretRequestSchema.safeParse({ gracePeriodHours }).success,
        String(gracePeriodHours),
      ).toBe(false);
    }
  });

  it('restricts key rotation to the actions and algorithms of the specification', () => {
    expect(RotateSigningKeyRequestSchema.safeParse({ action: 'promote_next' }).success).toBe(true);
    expect(RotateSigningKeyRequestSchema.safeParse({ action: 'revoke' }).success).toBe(false);
    for (const algorithm of ['HS256', 'none', 'RS512', 'PS256']) {
      expect(
        RotateSigningKeyRequestSchema.safeParse({ action: 'prepare_next', algorithm }).success,
        algorithm,
      ).toBe(false);
    }
  });

  it('requires a reason to revoke a key, and refuses a secret as the reason', () => {
    expect(RevokeSigningKeyRequestSchema.safeParse({}).success).toBe(false);
    expect(RevokeSigningKeyRequestSchema.safeParse({ reason: '   ' }).success).toBe(false);
    expect(RevokeSigningKeyRequestSchema.safeParse({ reason: 'a'.repeat(501) }).success).toBe(
      false,
    );
    expect(
      RevokeSigningKeyRequestSchema.safeParse({ reason: 'ab_sec_0123456789abcdefghijkl' }).success,
    ).toBe(false);
  });

  it('revokes the other sessions by default', () => {
    expect(RevokeSessionsQuerySchema.parse({})).toEqual({ scope: 'others' });
    expect(RevokeSessionsQuerySchema.safeParse({ scope: 'current' }).success).toBe(false);
  });
});
