import { describe, expect, it } from 'vitest';

import {
  API_ERROR_STATUS,
  buildPath,
  COOKIE_NAMES,
  ENDPOINT_TAGS,
  endpoints,
  InteractionRedirectResponseSchema,
  SPEC_VERSION,
} from '../src/index.js';
import type { EndpointAuthRequirement, EndpointContract } from '../src/index.js';

/**
 * Phase 1 rows of the inventory of the specification (section 4.1): route, auth, nominal status.
 * The only deviation is `POST /api/v1/auth/logout`, documented in the README: the specification
 * lists it as `Session + CSRF` but `FR-AUTH-09` makes it idempotent without a session.
 */
const INVENTORY: [string, EndpointAuthRequirement[], number[]][] = [
  ['GET /healthz', [], [200]],
  ['GET /readyz', [], [200, 503]],
  ['GET /api/v1/auth/csrf', [], [200]],
  ['GET /api/v1/auth/session', [], [200]],
  ['POST /api/v1/auth/register', ['csrf'], [202]],
  ['POST /api/v1/auth/login', ['csrf'], [200]],
  ['POST /api/v1/auth/logout', ['csrf'], [204]],
  ['POST /api/v1/auth/verify-email', ['csrf'], [200]],
  ['POST /api/v1/auth/resend-verification', ['csrf'], [202]],
  ['POST /api/v1/auth/forgot-password', ['csrf'], [202]],
  ['POST /api/v1/auth/reset-password', ['csrf'], [200]],
  ['GET /api/v1/interactions/:uid', ['interaction'], [200]],
  ['POST /api/v1/interactions/:uid/login', ['interaction', 'csrf'], [200]],
  ['POST /api/v1/interactions/:uid/consent', ['interaction', 'session', 'csrf'], [200]],
  ['POST /api/v1/interactions/:uid/abort', ['interaction', 'csrf'], [200]],
  ['GET /api/v1/account/profile', ['session'], [200]],
  ['PATCH /api/v1/account/profile', ['session', 'csrf'], [200]],
  ['POST /api/v1/account/password', ['session', 'csrf'], [200]],
  ['GET /api/v1/account/sessions', ['session'], [200]],
  ['DELETE /api/v1/account/sessions/:sessionId', ['session', 'csrf'], [204]],
  ['DELETE /api/v1/account/sessions', ['session', 'csrf'], [200]],
  ['GET /api/v1/account/apps', ['session'], [200]],
  ['DELETE /api/v1/account/apps/:clientId', ['session', 'csrf'], [204]],
  ['GET /api/v1/admin/clients', ['admin'], [200]],
  ['POST /api/v1/admin/clients', ['admin', 'csrf'], [201]],
  ['GET /api/v1/admin/clients/:id', ['admin'], [200]],
  ['PATCH /api/v1/admin/clients/:id', ['admin', 'csrf'], [200]],
  ['DELETE /api/v1/admin/clients/:id', ['admin', 'csrf'], [204]],
  ['POST /api/v1/admin/clients/:id/rotate-secret', ['admin', 'csrf'], [200]],
  ['GET /api/v1/admin/audit-logs', ['admin'], [200]],
  ['GET /api/v1/admin/keys', ['admin'], [200]],
  ['POST /api/v1/admin/keys/rotate', ['admin', 'csrf'], [200]],
  ['POST /api/v1/admin/keys/:kid/revoke', ['admin', 'csrf'], [200]],
];

/** Routes the specification defers to Phase 2. */
const PHASE_2_ROUTES = [
  '/api/v1/auth/mfa/verify',
  '/api/v1/interactions/:uid/mfa',
  '/api/v1/account/mfa',
  '/api/v1/account/mfa/totp/setup',
  '/api/v1/account/mfa/totp/verify',
  '/api/v1/account/mfa/recovery-codes/regenerate',
  '/api/v1/account/mfa/totp',
  '/api/v1/account/activity',
  '/api/v1/admin/users',
];

const contracts: [string, EndpointContract][] = Object.entries(endpoints);
const MUTATING = ['post', 'patch', 'delete'];

function route(contract: EndpointContract): string {
  return `${contract.method.toUpperCase()} ${contract.path}`;
}

describe('endpoint inventory (specification, section 4.1)', () => {
  it('contains exactly the Phase 1 endpoints, with their auth and nominal status', () => {
    const actual = contracts.map(([, contract]) => [
      route(contract),
      [...contract.auth].sort(),
      Object.keys(contract.responses).map(Number),
    ]);
    const expected = INVENTORY.map(([name, auth, statuses]) => [name, [...auth].sort(), statuses]);
    expect(actual).toEqual(expected);
    expect(contracts).toHaveLength(33);
  });

  it('excludes the Phase 2 endpoints', () => {
    const paths = contracts.map(([, contract]) => contract.path);
    for (const path of PHASE_2_ROUTES) {
      expect(paths, path).not.toContain(path);
    }
    expect(paths.filter((path) => path.includes('mfa'))).toEqual([]);
  });

  it('has a unique route and a tag matching its path for every endpoint', () => {
    const routes = contracts.map(([, contract]) => route(contract));
    expect(new Set(routes).size).toBe(routes.length);
    for (const [name, contract] of contracts) {
      expect(ENDPOINT_TAGS, name).toContain(contract.tag);
      const expectedTag = /^\/api\/v1\/([a-z]+)/.exec(contract.path)?.[1] ?? 'health';
      expect(contract.tag, name).toBe(expectedTag);
    }
  });

  it('declares a params schema for exactly the parameters of the path', () => {
    for (const [name, contract] of contracts) {
      const inPath = [...contract.path.matchAll(/:([A-Za-z]+)/g)].map((match) => match[1]);
      expect(Object.keys(contract.params?.shape ?? {}), name).toEqual(inPath);
    }
  });

  it('gives a body only to POST and PATCH, and a 204 no body', () => {
    for (const [name, contract] of contracts) {
      if (contract.body !== undefined) {
        expect(['post', 'patch'], name).toContain(contract.method);
      }
      if (204 in contract.responses) {
        expect(contract.responses[204], name).toBeNull();
      }
    }
  });
});

describe('security requirements of the endpoints', () => {
  it('requires CSRF protection on every mutating /api/v1 endpoint and on no other', () => {
    for (const [name, contract] of contracts) {
      const mutating = MUTATING.includes(contract.method);
      expect(contract.auth.includes('csrf'), name).toBe(mutating);
    }
  });

  it('requires the admin role on every /api/v1/admin endpoint and on no other', () => {
    for (const [name, contract] of contracts) {
      const isAdminPath = contract.path.startsWith('/api/v1/admin/');
      expect(contract.auth.includes('admin'), name).toBe(isAdminPath);
    }
  });

  it('requires a session on every /api/v1/account endpoint', () => {
    for (const [name, contract] of contracts) {
      if (contract.path.startsWith('/api/v1/account/')) {
        expect(contract.auth, name).toContain('session');
      }
    }
  });

  it('requires the interaction cookie on every /api/v1/interactions endpoint', () => {
    for (const [name, contract] of contracts) {
      const isInteraction = contract.path.startsWith('/api/v1/interactions/');
      expect(contract.auth.includes('interaction'), name).toBe(isInteraction);
    }
  });
});

describe('error codes of the endpoints', () => {
  it('declares each code once', () => {
    for (const [name, contract] of contracts) {
      expect(new Set(contract.errors).size, name).toBe(contract.errors.length);
    }
  });

  it('never reuses a success status for an error', () => {
    for (const [name, contract] of contracts) {
      const success = Object.keys(contract.responses).map(Number);
      for (const code of contract.errors) {
        expect(success, `${name} ${code}`).not.toContain(API_ERROR_STATUS[code]);
      }
    }
  });

  it('follows from what each endpoint requires', () => {
    for (const [name, contract] of contracts) {
      const errors: readonly string[] = contract.errors;
      const hasInput = ['params', 'query', 'body'].some((kind) => kind in contract);
      const needsSession = contract.auth.includes('session') || contract.auth.includes('admin');
      expect(errors.includes('VALIDATION_ERROR'), `${name} VALIDATION_ERROR`).toBe(hasInput);
      expect(errors.includes('CSRF_INVALID'), `${name} CSRF_INVALID`).toBe(
        contract.auth.includes('csrf'),
      );
      expect(errors.includes('UNAUTHORIZED'), `${name} UNAUTHORIZED`).toBe(needsSession);
      expect(errors.includes('FORBIDDEN'), `${name} FORBIDDEN`).toBe(
        contract.auth.includes('admin'),
      );
      expect(errors.includes('INTERACTION_NOT_FOUND'), `${name} INTERACTION_NOT_FOUND`).toBe(
        contract.auth.includes('interaction'),
      );
      expect(errors.includes('INTERACTION_EXPIRED'), `${name} INTERACTION_EXPIRED`).toBe(
        contract.auth.includes('interaction'),
      );
      if (contract.path.startsWith('/api/v1/')) {
        expect(errors, name).toContain('INTERNAL_ERROR');
        expect(errors, name).toContain('SERVICE_UNAVAILABLE');
      }
      expect(errors, name).not.toContain('MFA_INVALID_CODE');
    }
  });

  it('declares the errors the functional requirements name', () => {
    const expected = {
      register: ['PASSWORD_POLICY_VIOLATION', 'RATE_LIMITED'],
      login: ['INVALID_CREDENTIALS', 'RATE_LIMITED'],
      verifyEmail: ['TOKEN_INVALID_OR_EXPIRED'],
      resetPassword: ['TOKEN_INVALID_OR_EXPIRED', 'PASSWORD_POLICY_VIOLATION', 'RATE_LIMITED'],
      changePassword: ['CURRENT_PASSWORD_INVALID', 'PASSWORD_POLICY_VIOLATION'],
      interactionLogin: ['INVALID_CREDENTIALS', 'EMAIL_NOT_VERIFIED'],
      interactionConsent: ['EMAIL_NOT_VERIFIED'],
      revokeSession: ['SESSION_NOT_FOUND'],
      revokeAuthorizedApp: ['CONSENT_NOT_FOUND'],
      createClient: ['INVALID_REDIRECT_URI', 'CLIENT_ID_CONFLICT'],
      updateClient: ['INVALID_REDIRECT_URI', 'CLIENT_NOT_FOUND'],
      getClient: ['CLIENT_NOT_FOUND'],
      deleteClient: ['CLIENT_NOT_FOUND'],
      rotateClientSecret: ['CLIENT_NOT_FOUND'],
      rotateSigningKey: ['KEY_ROTATION_CONFLICT'],
      revokeSigningKey: ['KEY_ROTATION_CONFLICT'],
    } as const;
    for (const [name, codes] of Object.entries(expected)) {
      const errors: readonly string[] = endpoints[name as keyof typeof expected].errors;
      for (const code of codes) {
        expect(errors, `${name} ${code}`).toContain(code);
      }
    }
  });

  it('keeps the anti-enumeration endpoints free of any account-revealing error (SEC-13)', () => {
    const revealing = ['EMAIL_NOT_VERIFIED', 'INVALID_CREDENTIALS'];
    for (const name of ['register', 'forgotPassword', 'resendVerification'] as const) {
      const errors: readonly string[] = endpoints[name].errors;
      expect(
        errors.filter((code) => revealing.includes(code)),
        name,
      ).toEqual([]);
      expect(Object.keys(endpoints[name].responses), name).toEqual(['202']);
    }
  });

  it('answers a locked account as invalid credentials on both login routes (A26)', () => {
    for (const name of ['login', 'interactionLogin'] as const) {
      const errors: readonly string[] = endpoints[name].errors;
      expect(errors, name).toContain('INVALID_CREDENTIALS');
      expect(errors, name).not.toContain('ACCOUNT_LOCKED');
      expect(Object.keys(endpoints[name].responses).map(Number), name).not.toContain(423);
    }
  });
});

describe('buildPath', () => {
  it('replaces and percent-encodes the parameters', () => {
    expect(buildPath(endpoints.getClient.path, { id: 'abc' })).toBe('/api/v1/admin/clients/abc');
    expect(buildPath(endpoints.revokeSigningKey.path, { kid: 'k1' })).toBe(
      '/api/v1/admin/keys/k1/revoke',
    );
    expect(buildPath(endpoints.revokeAuthorizedApp.path, { clientId: '../admin/keys?x=1#y' })).toBe(
      '/api/v1/account/apps/..%2Fadmin%2Fkeys%3Fx%3D1%23y',
    );
    expect(buildPath(endpoints.healthz.path)).toBe('/healthz');
  });

  it('throws when a parameter is missing', () => {
    expect(() => buildPath(endpoints.getClient.path, {})).toThrow('Missing path parameter: id');
  });
});

describe('cookies (SEC-06)', () => {
  it('implements version 1.6.0 of the specification', () => {
    expect(SPEC_VERSION).toBe('1.6.0');
  });

  it('names the session, interaction, CSRF and resume cookies', () => {
    expect(COOKIE_NAMES).toEqual({
      secure: {
        session: '__Host-authbase_sid',
        interaction: '__Host-authbase_interaction',
        csrf: '__Host-authbase_csrf',
        resume: '__Secure-authbase_resume',
      },
      insecure: {
        session: 'authbase_sid',
        interaction: 'authbase_interaction',
        csrf: 'authbase_csrf',
        resume: 'authbase_resume',
      },
    });
  });

  it('keeps every cookie under the __Host- prefix, except the resume cookie', () => {
    const { resume, ...others } = COOKIE_NAMES.secure;
    expect(resume.startsWith('__Secure-')).toBe(true);
    for (const name of Object.values(others)) {
      expect(name.startsWith('__Host-'), name).toBe(true);
    }
  });

  it('names each development cookie after its secure counterpart, without the prefix', () => {
    for (const [purpose, name] of Object.entries(COOKIE_NAMES.secure)) {
      const insecure = COOKIE_NAMES.insecure[purpose as keyof typeof COOKIE_NAMES.insecure];
      expect(name.replace(/^__(?:Host|Secure)-/, ''), purpose).toBe(insecure);
    }
  });

  it('resumes an interaction on the path the resume cookie is scoped to', () => {
    const resume = { status: 'redirect', redirectTo: '/oauth/authorize/Xq3vJ8m2' };
    expect(InteractionRedirectResponseSchema.parse(resume)).toEqual(resume);
  });
});
