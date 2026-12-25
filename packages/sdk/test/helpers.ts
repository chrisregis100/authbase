import { createHash } from 'node:crypto';
import { createServer } from 'node:http';
import type { IncomingMessage, Server, ServerResponse } from 'node:http';

import { exportJWK, generateKeyPair, SignJWT } from 'jose';
import type { CryptoKey, JWK } from 'jose';

export const CLIENT_ID = 'ab_cli_testdemoapp00000001';
export const CLIENT_SECRET = 'ab_sec_test_secret_value_for_confidential';
export const USER_SUB = '0193f0c2-7c3a-7b1e-8f2a-1234567890ab';
export const SESSION_SID = '0193f0c2-7c3a-7b1e-8f2a-abcdef123456';

export interface MockOp {
  issuer: string;
  redirectUri: string;
  jwks: { keys: JWK[] };
  privateKey: CryptoKey;
  publicJwk: JWK;
  kid: string;
  lastTokenRequest?: URLSearchParams;
  lastRevokeRequest?: URLSearchParams;
  authorizationCodes: Map<
    string,
    { nonce: string; codeChallenge: string; redirectUri: string; scope: string }
  >;
  close: () => Promise<void>;
  setDiscovery: (document: Record<string, unknown>) => void;
  issueCode: (input: {
    nonce: string;
    codeChallenge: string;
    redirectUri: string;
    scope?: string;
  }) => string;
  signIdToken: (
    claims?: Record<string, unknown>,
    header?: Record<string, unknown>,
  ) => Promise<string>;
  signAccessToken: (
    claims?: Record<string, unknown>,
    header?: Record<string, unknown>,
  ) => Promise<string>;
}

function readBody(request: IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    request.on('data', (chunk: Buffer) => {
      chunks.push(chunk);
    });
    request.on('end', () => {
      resolve(Buffer.concat(chunks).toString('utf8'));
    });
    request.on('error', reject);
  });
}

function sendJson(response: ServerResponse, status: number, body: unknown): void {
  response.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
  response.end(JSON.stringify(body));
}

function computeS256(codeVerifier: string): string {
  return createHash('sha256').update(codeVerifier, 'ascii').digest('base64url');
}

function atHash(accessToken: string): string {
  const digest = createHash('sha256').update(accessToken, 'ascii').digest();
  return digest.subarray(0, digest.byteLength / 2).toString('base64url');
}

export async function startMockOp(): Promise<MockOp> {
  const { publicKey, privateKey } = await generateKeyPair('RS256', { extractable: true });
  const publicJwk = await exportJWK(publicKey);
  const kid = 'ab_k_test_1';
  publicJwk.kid = kid;
  publicJwk.alg = 'RS256';
  publicJwk.use = 'sig';

  const authorizationCodes = new Map<
    string,
    { nonce: string; codeChallenge: string; redirectUri: string; scope: string }
  >();

  let issuer = '';
  let discoveryOverride: Record<string, unknown> | undefined;
  const state: Pick<MockOp, 'lastTokenRequest' | 'lastRevokeRequest'> = {};

  const defaultDiscovery = (): Record<string, unknown> => ({
    issuer,
    authorization_endpoint: `${issuer}/oauth/authorize`,
    token_endpoint: `${issuer}/oauth/token`,
    userinfo_endpoint: `${issuer}/oauth/userinfo`,
    jwks_uri: `${issuer}/.well-known/jwks.json`,
    revocation_endpoint: `${issuer}/oauth/revoke`,
    end_session_endpoint: `${issuer}/oauth/logout`,
    response_types_supported: ['code'],
    response_modes_supported: ['query'],
    grant_types_supported: ['authorization_code', 'refresh_token'],
    subject_types_supported: ['public'],
    id_token_signing_alg_values_supported: ['RS256', 'ES256'],
    scopes_supported: ['openid', 'profile', 'email', 'offline_access'],
    token_endpoint_auth_methods_supported: ['client_secret_basic', 'client_secret_post', 'none'],
    code_challenge_methods_supported: ['S256'],
    authorization_response_iss_parameter_supported: true,
  });

  const server: Server = createServer((request, response) => {
    void (async () => {
      const url = new URL(request.url ?? '/', issuer);
      if (request.method === 'GET' && url.pathname === '/.well-known/openid-configuration') {
        sendJson(response, 200, discoveryOverride ?? defaultDiscovery());
        return;
      }
      if (request.method === 'GET' && url.pathname === '/.well-known/jwks.json') {
        sendJson(response, 200, { keys: [publicJwk] });
        return;
      }
      if (request.method === 'POST' && url.pathname === '/oauth/token') {
        const body = new URLSearchParams(await readBody(request));
        state.lastTokenRequest = body;
        const grantType = body.get('grant_type');
        if (grantType === 'authorization_code') {
          const code = body.get('code') ?? '';
          const pending = authorizationCodes.get(code);
          const verifier = body.get('code_verifier') ?? '';
          if (
            pending === undefined ||
            body.get('redirect_uri') !== pending.redirectUri ||
            computeS256(verifier) !== pending.codeChallenge
          ) {
            sendJson(response, 400, { error: 'invalid_grant' });
            return;
          }
          authorizationCodes.delete(code);
          const accessToken = await signAccessToken();
          const idToken = await signIdToken({
            nonce: pending.nonce,
            at_hash: atHash(accessToken),
          });
          sendJson(response, 200, {
            access_token: accessToken,
            token_type: 'Bearer',
            expires_in: 900,
            id_token: idToken,
            refresh_token: 'refresh-token-1',
            scope: pending.scope,
          });
          return;
        }
        if (grantType === 'refresh_token') {
          if (body.get('refresh_token') !== 'refresh-token-1') {
            sendJson(response, 400, { error: 'invalid_grant' });
            return;
          }
          const accessToken = await signAccessToken();
          const idToken = await signIdToken({ at_hash: atHash(accessToken) });
          sendJson(response, 200, {
            access_token: accessToken,
            token_type: 'Bearer',
            expires_in: 900,
            id_token: idToken,
            refresh_token: 'refresh-token-2',
            scope: 'openid profile email',
          });
          return;
        }
        sendJson(response, 400, { error: 'unsupported_grant_type' });
        return;
      }
      if (request.method === 'GET' && url.pathname === '/oauth/userinfo') {
        const authorization = request.headers.authorization ?? '';
        if (!authorization.startsWith('Bearer ')) {
          response.writeHead(401, { 'WWW-Authenticate': 'Bearer error="invalid_token"' });
          response.end();
          return;
        }
        sendJson(response, 200, {
          sub: USER_SUB,
          email: 'jane@example.test',
          email_verified: true,
          name: 'Jane Doe',
        });
        return;
      }
      if (request.method === 'POST' && url.pathname === '/oauth/revoke') {
        state.lastRevokeRequest = new URLSearchParams(await readBody(request));
        response.writeHead(200);
        response.end();
        return;
      }
      response.writeHead(404);
      response.end();
    })().catch(() => {
      response.writeHead(500);
      response.end();
    });
  });

  await new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      resolve();
    });
  });
  const address = server.address();
  if (address === null || typeof address === 'string') {
    throw new Error('mock OP failed to bind');
  }
  issuer = `http://127.0.0.1:${address.port}`;

  async function signIdToken(
    claims: Record<string, unknown> = {},
    header: Record<string, unknown> = {},
  ): Promise<string> {
    const now = Math.floor(Date.now() / 1000);
    return new SignJWT({
      sid: SESSION_SID,
      auth_time: now,
      nonce: 'nonce-1',
      email: 'jane@example.test',
      email_verified: true,
      name: 'Jane Doe',
      amr: ['pwd'],
      ...claims,
    })
      .setProtectedHeader({ alg: 'RS256', kid, typ: 'JWT', ...header })
      .setIssuer(typeof claims.iss === 'string' ? claims.iss : issuer)
      .setSubject(typeof claims.sub === 'string' ? claims.sub : USER_SUB)
      .setAudience(typeof claims.aud === 'string' ? claims.aud : CLIENT_ID)
      .setIssuedAt(typeof claims.iat === 'number' ? claims.iat : now)
      .setExpirationTime(typeof claims.exp === 'number' ? claims.exp : now + 900)
      .sign(privateKey);
  }

  async function signAccessToken(
    claims: Record<string, unknown> = {},
    header: Record<string, unknown> = {},
  ): Promise<string> {
    const now = Math.floor(Date.now() / 1000);
    return new SignJWT({
      client_id: CLIENT_ID,
      scope: 'openid profile email',
      sid: SESSION_SID,
      amr: ['pwd'],
      jti: 'opaque-jti-1',
      ...claims,
    })
      .setProtectedHeader({ alg: 'RS256', kid, typ: 'at+jwt', ...header })
      .setIssuer(typeof claims.iss === 'string' ? claims.iss : issuer)
      .setSubject(typeof claims.sub === 'string' ? claims.sub : USER_SUB)
      .setAudience(typeof claims.aud === 'string' ? claims.aud : `${issuer}/oauth/userinfo`)
      .setIssuedAt(typeof claims.iat === 'number' ? claims.iat : now)
      .setNotBefore(typeof claims.nbf === 'number' ? claims.nbf : now)
      .setExpirationTime(typeof claims.exp === 'number' ? claims.exp : now + 900)
      .sign(privateKey);
  }

  return {
    get issuer() {
      return issuer;
    },
    redirectUri: 'http://127.0.0.1:3001/api/auth/callback',
    jwks: { keys: [publicJwk] },
    privateKey,
    publicJwk,
    kid,
    get lastTokenRequest() {
      return state.lastTokenRequest;
    },
    get lastRevokeRequest() {
      return state.lastRevokeRequest;
    },
    authorizationCodes,
    close: () =>
      new Promise((resolve, reject) => {
        server.close((error) => {
          if (error) {
            reject(error);
            return;
          }
          resolve();
        });
      }),
    setDiscovery: (document) => {
      discoveryOverride = document;
    },
    issueCode: (input) => {
      const code = `code-${authorizationCodes.size + 1}-${Math.random().toString(16).slice(2)}`;
      authorizationCodes.set(code, {
        nonce: input.nonce,
        codeChallenge: input.codeChallenge,
        redirectUri: input.redirectUri,
        scope: input.scope ?? 'openid profile email',
      });
      return code;
    },
    signIdToken,
    signAccessToken,
  };
}

export function clientConfig(op: MockOp, overrides: Record<string, unknown> = {}) {
  return {
    issuer: op.issuer,
    clientId: CLIENT_ID,
    clientSecret: CLIENT_SECRET,
    redirectUri: op.redirectUri,
    postLogoutRedirectUri: 'http://127.0.0.1:3001',
    allowInsecureLoopback: true,
    ...overrides,
  };
}
