import { createRoute } from '@hono/zod-openapi';
import type { RouteConfig } from '@hono/zod-openapi';
import type { z } from 'zod';

import { endpoints } from '../endpoints.js';
import type { EndpointAuthRequirement, EndpointContract, EndpointName } from '../endpoints.js';
import { API_ERROR_STATUS, ApiErrorSchema } from '../errors.js';
import type { ApiErrorCode, ApiErrorStatus } from '../errors.js';

type ToOpenApiPath<Path extends string> = Path extends `${infer Head}/:${infer Param}/${infer Tail}`
  ? `${Head}/{${Param}}/${ToOpenApiPath<Tail>}`
  : Path extends `${infer Head}/:${infer Param}`
    ? `${Head}/{${Param}}`
    : Path;

interface JsonResponse<Schema extends z.ZodType> {
  description: string;
  content: { 'application/json': { schema: Schema } };
}

interface EmptyResponse {
  description: string;
}

type RequestParams<Contract> = Contract extends { params: infer Params extends z.ZodObject }
  ? { params: Params }
  : unknown;

type RequestQuery<Contract> = Contract extends { query: infer Query extends z.ZodObject }
  ? { query: Query }
  : unknown;

type RequestBody<Contract> = Contract extends { body: infer Body extends z.ZodType }
  ? { body: { required: true; content: { 'application/json': { schema: Body } } } }
  : unknown;

type RouteRequest<Contract> = Contract extends { params: z.ZodObject }
  ? { request: RequestParams<Contract> & RequestQuery<Contract> & RequestBody<Contract> }
  : Contract extends { query: z.ZodObject }
    ? { request: RequestQuery<Contract> & RequestBody<Contract> }
    : Contract extends { body: z.ZodType }
      ? { request: RequestBody<Contract> }
      : unknown;

type RouteResponses<Contract extends EndpointContract> = {
  [Status in keyof Contract['responses']]: Contract['responses'][Status] extends z.ZodType
    ? JsonResponse<Contract['responses'][Status]>
    : EmptyResponse;
} & {
  [Status in ApiErrorStatus<Contract['errors'][number]>]: JsonResponse<typeof ApiErrorSchema>;
};

/** `@hono/zod-openapi` route of an endpoint contract, as `createRoute` would infer it. */
export type OpenApiRoute<Contract extends EndpointContract> = {
  method: Contract['method'];
  path: ToOpenApiPath<Contract['path']>;
  operationId: string;
  summary: string;
  tags: [Contract['tag']];
  security: Record<string, string[]>[];
  responses: RouteResponses<Contract>;
  getRoutingPath(): Contract['path'];
} & RouteRequest<Contract>;

export type OpenApiRoutes = {
  [Name in EndpointName]: OpenApiRoute<(typeof endpoints)[Name]>;
};

export const SECURITY_SCHEMES = {
  session: 'sessionCookie',
  interaction: 'interactionCookie',
  csrf: 'csrfToken',
} as const;

const SECURITY_SCHEME_OF: Record<EndpointAuthRequirement, string> = {
  session: SECURITY_SCHEMES.session,
  admin: SECURITY_SCHEMES.session,
  interaction: SECURITY_SCHEMES.interaction,
  csrf: SECURITY_SCHEMES.csrf,
};

const REASON_PHRASES: Record<number, string> = {
  200: 'OK',
  201: 'Created',
  202: 'Accepted',
  204: 'No Content',
  503: 'Service Unavailable',
};

function toOpenApiPath(path: string): string {
  return path.replaceAll(/:([A-Za-z][A-Za-z0-9]*)/g, '{$1}');
}

function jsonResponse(description: string, schema: z.ZodType) {
  return { description, content: { 'application/json': { schema } } };
}

function successResponses(contract: EndpointContract): RouteConfig['responses'] {
  return Object.fromEntries(
    Object.entries(contract.responses).map(([status, schema]) => {
      const description = REASON_PHRASES[Number(status)] ?? `HTTP ${status}`;
      return [status, schema === null ? { description } : jsonResponse(description, schema)];
    }),
  );
}

function errorResponses(contract: EndpointContract): RouteConfig['responses'] {
  const codesByStatus = new Map<number, ApiErrorCode[]>();
  for (const code of contract.errors) {
    const status = API_ERROR_STATUS[code];
    codesByStatus.set(status, [...(codesByStatus.get(status) ?? []), code]);
  }
  return Object.fromEntries(
    [...codesByStatus].map(([status, codes]) => [
      status,
      jsonResponse(codes.map((code) => `\`${code}\``).join(', '), ApiErrorSchema),
    ]),
  );
}

function security(contract: EndpointContract): Record<string, string[]>[] {
  if (contract.auth.length === 0) {
    return [];
  }
  return [Object.fromEntries(contract.auth.map((item) => [SECURITY_SCHEME_OF[item], []]))];
}

function toRoute<Name extends EndpointName>(name: Name): OpenApiRoutes[Name] {
  const contract: EndpointContract = endpoints[name];
  const request: NonNullable<RouteConfig['request']> = {
    ...(contract.params === undefined ? {} : { params: contract.params }),
    ...(contract.query === undefined ? {} : { query: contract.query }),
    ...(contract.body === undefined
      ? {}
      : { body: { required: true, content: { 'application/json': { schema: contract.body } } } }),
  };
  const route = createRoute({
    method: contract.method,
    path: toOpenApiPath(contract.path),
    operationId: name,
    summary: contract.summary,
    tags: [contract.tag],
    security: security(contract),
    'x-authbase-auth': [...contract.auth],
    'x-authbase-error-codes': [...contract.errors],
    ...(Object.keys(request).length === 0 ? {} : { request }),
    responses: { ...successResponses(contract), ...errorResponses(contract) },
  });
  // The mapped type restates, per endpoint, what `createRoute` infers from a literal: the
  // compiler cannot follow the conditional spreads above.
  return route as unknown as OpenApiRoutes[Name];
}

function toRoutes(): OpenApiRoutes {
  const names = Object.keys(endpoints) as EndpointName[];
  return Object.fromEntries(names.map((name) => [name, toRoute(name)])) as OpenApiRoutes;
}

/**
 * One `@hono/zod-openapi` route per endpoint, keyed like `endpoints`:
 * `app.openapi(routes.login, handler)`.
 */
export const routes: OpenApiRoutes = toRoutes();
