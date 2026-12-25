import { OpenAPIHono } from '@hono/zod-openapi';

import { ENDPOINT_TAGS } from '../endpoints.js';
import { API_ERROR_DETAILS_SCHEMAS } from '../errors.js';
import { COOKIE_NAMES, CSRF_HEADER_NAME, SPEC_VERSION } from '../primitives.js';
import { routes, SECURITY_SCHEMES } from './routes.js';

type OpenApiRegistry = OpenAPIHono['openAPIRegistry'];
type OpenApiDocumentConfig = Parameters<OpenAPIHono['getOpenAPI31Document']>[0];
type OpenApiDocument = ReturnType<OpenAPIHono['getOpenAPI31Document']>;

const TAG_DESCRIPTIONS: Record<(typeof ENDPOINT_TAGS)[number], string> = {
  health: 'Liveness and readiness probes.',
  auth: 'Account creation, sign-in and password recovery.',
  interactions: 'Interactive steps of an OIDC authorization request.',
  account: 'Self-service portal of the signed-in user.',
  admin: 'Administration console: OAuth clients, audit log and signing keys.',
};

export const openApiDocumentConfig: OpenApiDocumentConfig = {
  openapi: '3.1.0',
  info: {
    title: 'AuthBase SSO internal API',
    version: SPEC_VERSION,
    description:
      'Endpoints served by `apps/idp-api` to `apps/web`. The OAuth 2.0 and OpenID Connect ' +
      'endpoints (`/oauth/*`, `/.well-known/*`) are described by their own specifications.',
  },
  servers: [{ url: '/', description: 'Public origin of AuthBase, behind the reverse proxy.' }],
  tags: ENDPOINT_TAGS.map((name) => ({ name, description: TAG_DESCRIPTIONS[name] })),
};

/**
 * Registers what the routes rely on without embedding it: the security schemes, and the `details`
 * schemas of the error codes that have one.
 */
export function registerSharedComponents(registry: OpenApiRegistry): void {
  for (const schema of new Set(Object.values(API_ERROR_DETAILS_SCHEMAS))) {
    const { id } = schema.meta() ?? {};
    if (id !== undefined) {
      registry.register(id, schema);
    }
  }
  registry.registerComponent('securitySchemes', SECURITY_SCHEMES.session, {
    type: 'apiKey',
    in: 'cookie',
    name: COOKIE_NAMES.secure.session,
    description: 'Session cookie. Administration endpoints also require the `admin` role.',
  });
  registry.registerComponent('securitySchemes', SECURITY_SCHEMES.interaction, {
    type: 'apiKey',
    in: 'cookie',
    name: COOKIE_NAMES.secure.interaction,
    description:
      'Interaction cookie set by `/oauth/authorize`; it must match the `uid` of the path.',
  });
  registry.registerComponent('securitySchemes', SECURITY_SCHEMES.csrf, {
    type: 'apiKey',
    in: 'header',
    name: CSRF_HEADER_NAME,
    description:
      `Double-submit token: must equal the token of the \`${COOKIE_NAMES.secure.csrf}\` cookie. ` +
      'The `Origin` header must also be the public origin of AuthBase.',
  });
}

/** OpenAPI 3.1 document of every Phase 1 endpoint. */
export function buildOpenApiDocument(): OpenApiDocument {
  const app = new OpenAPIHono();
  registerSharedComponents(app.openAPIRegistry);
  for (const route of Object.values(routes)) {
    app.openAPIRegistry.registerPath(route);
  }
  return app.getOpenAPI31Document(openApiDocumentConfig);
}
