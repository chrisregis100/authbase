import { readFile } from 'node:fs/promises';

import { OpenAPIHono } from '@hono/zod-openapi';
import { afterEach, describe, expect, expectTypeOf, it, vi } from 'vitest';

import {
  API_ERROR_STATUS,
  endpoints,
  toValidationErrorDetails,
  validationErrorCode,
} from '../src/index.js';
import type {
  ApiError,
  EndpointContract,
  EndpointName,
  ListClientsQuery,
  LoginRequest,
} from '../src/index.js';
import { buildOpenApiDocument, routes, SECURITY_SCHEMES } from '../src/openapi/index.js';
import { CLIENT_UUID, USER_ID, validInputs } from './fixtures.js';

interface Operation {
  operationId: string;
  tags: string[];
  security: Record<string, string[]>[];
  parameters?: { name: string; in: string; required: boolean }[];
  requestBody?: { required: boolean; content: Record<string, { schema: { $ref?: string } }> };
  responses: Record<string, { description: string; content?: Record<string, unknown> }>;
  'x-authbase-error-codes'?: string[];
}

interface Document {
  openapi: string;
  paths: Record<string, Record<string, Operation>>;
  components: {
    schemas: Record<string, Record<string, unknown>>;
    securitySchemes: Record<string, unknown>;
  };
}

const document = buildOpenApiDocument() as unknown as Document;
const operations = Object.entries(document.paths).flatMap(([path, item]) =>
  Object.entries(item).map(([method, operation]) => ({ path, method, operation })),
);
const names = Object.keys(endpoints) as EndpointName[];

function findRefs(value: unknown): string[] {
  if (Array.isArray(value)) {
    return value.flatMap(findRefs);
  }
  if (typeof value === 'object' && value !== null) {
    return Object.entries(value).flatMap(([key, item]) =>
      key === '$ref' && typeof item === 'string' ? [item] : findRefs(item),
    );
  }
  return [];
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe('OpenAPI document', () => {
  it('is generated without any warning', () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    const error = vi.spyOn(console, 'error').mockImplementation(() => undefined);
    const log = vi.spyOn(console, 'log').mockImplementation(() => undefined);
    buildOpenApiDocument();
    expect(warn).not.toHaveBeenCalled();
    expect(error).not.toHaveBeenCalled();
    expect(log).not.toHaveBeenCalled();
  });

  it('is deterministic and matches the committed openapi.json', async () => {
    const committed: unknown = JSON.parse(
      await readFile(new URL('../openapi.json', import.meta.url), 'utf8'),
    );
    expect(JSON.parse(JSON.stringify(buildOpenApiDocument()))).toEqual(committed);
    expect(JSON.parse(JSON.stringify(document))).toEqual(committed);
  });

  it('describes every endpoint once, under its name', () => {
    expect(document.openapi).toBe('3.1.0');
    expect(operations.map(({ operation }) => operation.operationId).sort()).toEqual(
      [...names].sort(),
    );
    for (const name of names) {
      const contract: EndpointContract = endpoints[name];
      const path = contract.path.replaceAll(/:([A-Za-z]+)/g, '{$1}');
      expect(document.paths[path]?.[contract.method]?.operationId, name).toBe(name);
    }
  });

  it('resolves every reference', () => {
    const refs = findRefs(document);
    expect(refs.length).toBeGreaterThan(100);
    for (const ref of new Set(refs)) {
      const name = /^#\/components\/schemas\/(.+)$/.exec(ref)?.[1];
      expect(name, ref).toBeDefined();
      expect(document.components.schemas, ref).toHaveProperty(name ?? '');
    }
  });

  it('documents the success and error statuses of each endpoint', () => {
    for (const name of names) {
      const contract: EndpointContract = endpoints[name];
      const operation = operations.find((item) => item.operation.operationId === name)?.operation;
      const expected = new Set([
        ...Object.keys(contract.responses),
        ...contract.errors.map((code) => String(API_ERROR_STATUS[code])),
      ]);
      expect(Object.keys(operation?.responses ?? {}).sort(), name).toEqual([...expected].sort());
      for (const code of contract.errors) {
        const response = operation?.responses[String(API_ERROR_STATUS[code])];
        expect(response?.description, `${name} ${code}`).toContain(`\`${code}\``);
        expect(findRefs(response), `${name} ${code}`).toEqual(['#/components/schemas/ApiError']);
      }
    }
  });

  it('closes every request body to unknown properties', () => {
    const bodies = operations.filter(({ operation }) => operation.requestBody !== undefined);
    expect(bodies).toHaveLength(names.filter((name) => 'body' in endpoints[name]).length);
    for (const { operation } of bodies) {
      expect(operation.requestBody?.required, operation.operationId).toBe(true);
      const ref = operation.requestBody?.content['application/json']?.schema.$ref ?? '';
      const schema = document.components.schemas[ref.replace('#/components/schemas/', '')];
      expect(schema?.['additionalProperties'], operation.operationId).toBe(false);
    }
  });

  it('documents path and query parameters', () => {
    for (const name of names) {
      const contract: EndpointContract = endpoints[name];
      const operation = operations.find((item) => item.operation.operationId === name)?.operation;
      const documented = (operation?.parameters ?? []).map((item) => `${item.in}:${item.name}`);
      const expected = [
        ...Object.keys(contract.params?.shape ?? {}).map((key) => `path:${key}`),
        ...Object.keys(contract.query?.shape ?? {}).map((key) => `query:${key}`),
      ];
      expect(documented.sort(), name).toEqual(expected.sort());
      for (const parameter of operation?.parameters ?? []) {
        expect(parameter.required, `${name} ${parameter.name}`).toBe(parameter.in === 'path');
      }
    }
  });

  it('states the security requirements of each endpoint', () => {
    expect(Object.keys(document.components.securitySchemes).sort()).toEqual(
      Object.values(SECURITY_SCHEMES).sort(),
    );
    for (const { method, path, operation } of operations) {
      const schemes = operation.security.flatMap((requirement) => Object.keys(requirement));
      const mutating = method !== 'get';
      expect(schemes.includes(SECURITY_SCHEMES.csrf), operation.operationId).toBe(mutating);
      if (path.startsWith('/api/v1/admin/') || path.startsWith('/api/v1/account/')) {
        expect(schemes, operation.operationId).toContain(SECURITY_SCHEMES.session);
      }
      if (path.startsWith('/api/v1/interactions/')) {
        expect(schemes, operation.operationId).toContain(SECURITY_SCHEMES.interaction);
      }
    }
  });

  it('documents the details of the errors that have some', () => {
    for (const name of ['ApiError', 'ValidationErrorDetails', 'PasswordPolicyViolationDetails']) {
      expect(document.components.schemas, name).toHaveProperty(name);
    }
    expect(document.components.schemas).not.toHaveProperty('AccountLockedDetails');
  });

  it('does not document 423 ACCOUNT_LOCKED on either login route (A26)', () => {
    for (const path of ['/api/v1/auth/login', '/api/v1/interactions/{uid}/login']) {
      const operation = document.paths[path]?.post;
      expect(operation, path).toBeDefined();
      expect(operation?.responses, path).not.toHaveProperty('423');
      expect(operation?.['x-authbase-error-codes'], path).not.toContain('ACCOUNT_LOCKED');
    }
  });
});

describe('routes for @hono/zod-openapi', () => {
  function createApp() {
    const app = new OpenAPIHono({
      defaultHook: (result, c) => {
        if (result.success) {
          return undefined;
        }
        const code = validationErrorCode(result.error.issues);
        const body: ApiError = {
          code,
          message: 'Les données soumises sont invalides.',
          details: toValidationErrorDetails(result.error.issues),
          requestId: USER_ID,
        };
        return c.json(body, API_ERROR_STATUS[code]);
      },
    });
    app.openapi(routes.login, (c) => {
      const body = c.req.valid('json');
      expectTypeOf(body).toEqualTypeOf<LoginRequest>();
      return c.json({ status: 'mfa_required' as const, mfaChallengeId: body.email }, 200);
    });
    app.openapi(routes.listClients, (c) => {
      const query = c.req.valid('query');
      expectTypeOf(query).toEqualTypeOf<ListClientsQuery>();
      return c.json({ items: [], pageInfo: { nextCursor: null, hasMore: query.limit > 3 } }, 200);
    });
    app.openapi(routes.createClient, (c) => {
      const body = c.req.valid('json');
      expectTypeOf(body.isFirstParty).toEqualTypeOf<boolean>();
      return c.json(
        { code: 'CLIENT_ID_CONFLICT' as const, message: body.name, requestId: 'r' },
        409,
      );
    });
    app.openapi(routes.rotateClientSecret, (c) => {
      const { id } = c.req.valid('param');
      const { gracePeriodHours } = c.req.valid('json');
      expectTypeOf(gracePeriodHours).toEqualTypeOf<number | undefined>();
      return c.json({ clientId: id.slice(0, 8), clientSecret: 'ab_sec_x' }, 200);
    });
    app.openapi(routes.revokeSigningKey, (c) => {
      const { kid } = c.req.valid('param');
      const { reason } = c.req.valid('json');
      return c.json({ revokedKid: `${kid}:${reason}` }, 200);
    });
    app.openapi(routes.logout, (c) => c.body(null, 204));
    return app;
  }

  function post(path: string, body: unknown) {
    return createApp().request(path, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(body),
    });
  }

  it('keeps the literal path of the specification for routing', () => {
    expect(routes.revokeSigningKey.getRoutingPath()).toBe('/api/v1/admin/keys/:kid/revoke');
    expectTypeOf(routes.revokeSigningKey.path).toEqualTypeOf<'/api/v1/admin/keys/{kid}/revoke'>();
    expectTypeOf(routes.login.method).toEqualTypeOf<'post'>();
    for (const name of names) {
      expect(routes[name].getRoutingPath(), name).toBe(endpoints[name].path);
    }
  });

  it('passes the parsed, normalized input to the handler', async () => {
    const response = await post('/api/v1/auth/login', {
      email: ' ADA@Example.com ',
      password: 'x',
    });
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({
      status: 'mfa_required',
      mfaChallengeId: 'ada@example.com',
    });
  });

  it('answers 400 VALIDATION_ERROR to an unknown body property', async () => {
    const response = await post('/api/v1/auth/login', {
      email: 'ada@example.com',
      password: 'x',
      role: 'admin',
    });
    expect(response.status).toBe(400);
    const body = (await response.json()) as ApiError;
    expect(body.code).toBe('VALIDATION_ERROR');
    expect(body.details?.['formErrors']).toHaveLength(1);
  });

  it('answers 400 VALIDATION_ERROR to an unknown query parameter', async () => {
    const app = createApp();
    expect((await app.request('/api/v1/admin/clients?limit=5&offset=10')).status).toBe(400);
    const response = await app.request('/api/v1/admin/clients?limit=5');
    expect(await response.json()).toEqual({
      items: [],
      pageInfo: { nextCursor: null, hasMore: true },
    });
  });

  it('answers 400 INVALID_REDIRECT_URI to a forbidden redirect URI', async () => {
    const response = await post('/api/v1/admin/clients', {
      ...validInputs.createClient.body,
      redirectUris: ['https://*.example.com/callback'],
    });
    expect(response.status).toBe(400);
    const body = (await response.json()) as ApiError;
    expect(body.code).toBe('INVALID_REDIRECT_URI');
    expect(Object.keys(body.details?.['fieldErrors'] ?? {})).toEqual(['redirectUris.0']);
  });

  it('validates path parameters', async () => {
    const valid = await post(`/api/v1/admin/clients/${CLIENT_UUID}/rotate-secret`, {});
    expect(valid.status).toBe(200);
    const invalid = await post('/api/v1/admin/clients/not-a-uuid/rotate-secret', {});
    expect(invalid.status).toBe(400);
  });

  it('never hands an unvalidated body to the handler', async () => {
    const app = createApp();
    const missing = await app.request('/api/v1/admin/keys/k1/revoke', { method: 'POST' });
    expect(missing.status).toBe(400);
    // Thrown as an `HTTPException` before validation: the application maps it in `onError`.
    const text = await app.request('/api/v1/admin/keys/k1/revoke', {
      method: 'POST',
      headers: { 'content-type': 'text/plain' },
      body: JSON.stringify({ reason: 'x' }),
    });
    expect(text.status).toBe(415);
    const form = await app.request('/api/v1/auth/login', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: 'email=ada%40example.com&password=x',
    });
    expect(form.status).toBe(415);
    const optional = await app.request(`/api/v1/admin/clients/${CLIENT_UUID}/rotate-secret`, {
      method: 'POST',
    });
    expect(optional.status).toBe(200);
  });

  it('serves an endpoint without input', async () => {
    const response = await createApp().request('/api/v1/auth/logout', { method: 'POST' });
    expect(response.status).toBe(204);
  });
});
