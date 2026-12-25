import { z } from 'zod';

import { DEFAULT_DISCOVERY_CACHE_TTL_MS, REQUIRED_SCOPE, SIGNING_ALGORITHMS } from './constants.js';
import { AuthBaseError } from './errors.js';
import { fetchJson } from './http.js';
import type { ResolvedAuthBaseConfig } from './config.js';
import type { OidcDiscoveryDocument } from './types.js';
import { assertIssuerEndpoint } from './uri.js';

const DiscoverySchema = z
  .object({
    issuer: z.string().min(1),
    authorization_endpoint: z.string().min(1),
    token_endpoint: z.string().min(1),
    userinfo_endpoint: z.string().min(1),
    jwks_uri: z.string().min(1),
    revocation_endpoint: z.string().min(1),
    end_session_endpoint: z.string().min(1),
    response_types_supported: z.array(z.string()),
    response_modes_supported: z.array(z.string()),
    grant_types_supported: z.array(z.string()),
    subject_types_supported: z.array(z.string()),
    id_token_signing_alg_values_supported: z.array(z.string()),
    scopes_supported: z.array(z.string()),
    token_endpoint_auth_methods_supported: z.array(z.string()),
    code_challenge_methods_supported: z.array(z.string()),
    authorization_response_iss_parameter_supported: z.literal(true),
    backchannel_logout_supported: z.boolean().optional(),
    backchannel_logout_session_supported: z.boolean().optional(),
  })
  .loose();

export interface DiscoveryCache {
  document?: OidcDiscoveryDocument;
  fetchedAtMs?: number;
}

function includesAll(haystack: readonly string[], needles: readonly string[]): boolean {
  return needles.every((needle) => haystack.includes(needle));
}

export function parseDiscoveryDocument(
  body: unknown,
  config: ResolvedAuthBaseConfig,
): OidcDiscoveryDocument {
  const parsed = DiscoverySchema.safeParse(body);
  if (!parsed.success) {
    throw new AuthBaseError('INVALID_DISCOVERY', 'OIDC discovery metadata is invalid');
  }
  const document = parsed.data;
  if (document.issuer !== config.issuer) {
    throw new AuthBaseError(
      'ISSUER_MISMATCH',
      'Discovery issuer does not match the configured issuer',
    );
  }
  if (!document.response_types_supported.includes('code')) {
    throw new AuthBaseError('INVALID_DISCOVERY', 'Discovery must support response_type=code');
  }
  if (
    document.response_modes_supported.length !== 1 ||
    document.response_modes_supported[0] !== 'query'
  ) {
    throw new AuthBaseError(
      'INVALID_DISCOVERY',
      'Discovery must advertise response_modes_supported=["query"]',
    );
  }
  if (!document.grant_types_supported.includes('authorization_code')) {
    throw new AuthBaseError('INVALID_DISCOVERY', 'Discovery must support authorization_code');
  }
  if (!document.subject_types_supported.includes('public')) {
    throw new AuthBaseError('INVALID_DISCOVERY', 'Discovery must support subject type public');
  }
  if (!includesAll(document.scopes_supported, [REQUIRED_SCOPE])) {
    throw new AuthBaseError('INVALID_DISCOVERY', 'Discovery must support the openid scope');
  }
  if (!document.code_challenge_methods_supported.includes('S256')) {
    throw new AuthBaseError('INVALID_DISCOVERY', 'Discovery must support PKCE S256');
  }
  if (document.code_challenge_methods_supported.includes('plain')) {
    throw new AuthBaseError('INVALID_DISCOVERY', 'Discovery must not support PKCE plain');
  }
  const advertisedAlgs = document.id_token_signing_alg_values_supported;
  if (advertisedAlgs.includes('none') || advertisedAlgs.some((alg) => alg.startsWith('HS'))) {
    throw new AuthBaseError(
      'INVALID_DISCOVERY',
      'Discovery advertises a forbidden signing algorithm',
    );
  }
  if (!SIGNING_ALGORITHMS.some((alg) => advertisedAlgs.includes(alg))) {
    throw new AuthBaseError('INVALID_DISCOVERY', 'Discovery must support RS256 or ES256');
  }

  const endpoints: Array<[string, string]> = [
    [document.authorization_endpoint, 'authorization_endpoint'],
    [document.token_endpoint, 'token_endpoint'],
    [document.userinfo_endpoint, 'userinfo_endpoint'],
    [document.jwks_uri, 'jwks_uri'],
    [document.revocation_endpoint, 'revocation_endpoint'],
    [document.end_session_endpoint, 'end_session_endpoint'],
  ];
  for (const [endpoint, label] of endpoints) {
    assertIssuerEndpoint(endpoint, config.issuerUrl, config.allowInsecureLoopback, label);
  }

  return {
    issuer: document.issuer,
    authorization_endpoint: document.authorization_endpoint,
    token_endpoint: document.token_endpoint,
    userinfo_endpoint: document.userinfo_endpoint,
    jwks_uri: document.jwks_uri,
    revocation_endpoint: document.revocation_endpoint,
    end_session_endpoint: document.end_session_endpoint,
    response_types_supported: document.response_types_supported,
    response_modes_supported: document.response_modes_supported,
    grant_types_supported: document.grant_types_supported,
    subject_types_supported: document.subject_types_supported,
    id_token_signing_alg_values_supported: document.id_token_signing_alg_values_supported,
    scopes_supported: document.scopes_supported,
    token_endpoint_auth_methods_supported: document.token_endpoint_auth_methods_supported,
    code_challenge_methods_supported: document.code_challenge_methods_supported,
    authorization_response_iss_parameter_supported: true,
    ...(document.backchannel_logout_supported === undefined
      ? {}
      : { backchannel_logout_supported: document.backchannel_logout_supported }),
    ...(document.backchannel_logout_session_supported === undefined
      ? {}
      : { backchannel_logout_session_supported: document.backchannel_logout_session_supported }),
  };
}

export async function discover(
  config: ResolvedAuthBaseConfig,
  cache: DiscoveryCache,
  nowMs: number = Date.now(),
): Promise<OidcDiscoveryDocument> {
  if (
    cache.document !== undefined &&
    cache.fetchedAtMs !== undefined &&
    nowMs - cache.fetchedAtMs < DEFAULT_DISCOVERY_CACHE_TTL_MS
  ) {
    return cache.document;
  }

  const discoveryUrl = `${config.issuer}/.well-known/openid-configuration`;
  const { response, body } = await fetchJson(
    discoveryUrl,
    { method: 'GET', headers: { Accept: 'application/json' } },
    'DISCOVERY_FAILED',
    'OIDC discovery request failed',
  );
  if (!response.ok) {
    throw new AuthBaseError('DISCOVERY_FAILED', 'OIDC discovery request failed');
  }
  const document = parseDiscoveryDocument(body, config);
  cache.document = document;
  cache.fetchedAtMs = nowMs;
  return document;
}
