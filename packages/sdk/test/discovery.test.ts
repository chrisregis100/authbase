import { afterEach, describe, expect, it } from 'vitest';

import { createAuthBaseClient } from '../src/index.js';
import { clientConfig, startMockOp } from './helpers.js';
import type { MockOp } from './helpers.js';

describe('OIDC discovery', () => {
  let op: MockOp | undefined;

  afterEach(async () => {
    await op?.close();
    op = undefined;
  });

  it('loads and caches a valid discovery document with an exact issuer match', async () => {
    op = await startMockOp();
    const client = createAuthBaseClient(clientConfig(op));
    const first = await client.discover();
    const second = await client.discover();
    expect(first.issuer).toBe(op.issuer);
    expect(first.response_modes_supported).toEqual(['query']);
    expect(first.code_challenge_methods_supported).toEqual(['S256']);
    expect(second).toBe(first);
  });

  it('rejects discovery whose issuer does not match exactly', async () => {
    op = await startMockOp();
    op.setDiscovery({
      issuer: `${op.issuer}/`,
      authorization_endpoint: `${op.issuer}/oauth/authorize`,
      token_endpoint: `${op.issuer}/oauth/token`,
      userinfo_endpoint: `${op.issuer}/oauth/userinfo`,
      jwks_uri: `${op.issuer}/.well-known/jwks.json`,
      revocation_endpoint: `${op.issuer}/oauth/revoke`,
      end_session_endpoint: `${op.issuer}/oauth/logout`,
      response_types_supported: ['code'],
      response_modes_supported: ['query'],
      grant_types_supported: ['authorization_code', 'refresh_token'],
      subject_types_supported: ['public'],
      id_token_signing_alg_values_supported: ['RS256', 'ES256'],
      scopes_supported: ['openid', 'profile', 'email', 'offline_access'],
      token_endpoint_auth_methods_supported: ['client_secret_basic', 'none'],
      code_challenge_methods_supported: ['S256'],
      authorization_response_iss_parameter_supported: true,
    });
    const client = createAuthBaseClient(clientConfig(op));
    await expect(client.discover()).rejects.toMatchObject({ code: 'ISSUER_MISMATCH' });
  });

  it('rejects discovery that advertises fragment or PKCE plain', async () => {
    op = await startMockOp();
    const client = createAuthBaseClient(clientConfig(op));
    op.setDiscovery({
      issuer: op.issuer,
      authorization_endpoint: `${op.issuer}/oauth/authorize`,
      token_endpoint: `${op.issuer}/oauth/token`,
      userinfo_endpoint: `${op.issuer}/oauth/userinfo`,
      jwks_uri: `${op.issuer}/.well-known/jwks.json`,
      revocation_endpoint: `${op.issuer}/oauth/revoke`,
      end_session_endpoint: `${op.issuer}/oauth/logout`,
      response_types_supported: ['code'],
      response_modes_supported: ['query', 'fragment'],
      grant_types_supported: ['authorization_code', 'refresh_token'],
      subject_types_supported: ['public'],
      id_token_signing_alg_values_supported: ['RS256'],
      scopes_supported: ['openid'],
      token_endpoint_auth_methods_supported: ['none'],
      code_challenge_methods_supported: ['S256'],
      authorization_response_iss_parameter_supported: true,
    });
    await expect(client.discover()).rejects.toMatchObject({ code: 'INVALID_DISCOVERY' });
  });

  it('rejects incomplete discovery metadata', async () => {
    op = await startMockOp();
    op.setDiscovery({ issuer: op.issuer });
    const client = createAuthBaseClient(clientConfig(op));
    await expect(client.discover()).rejects.toMatchObject({ code: 'INVALID_DISCOVERY' });
  });
});
