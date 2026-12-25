import { hashOpaqueToken } from '@authbase/crypto';
import { oauthClients } from '@authbase/db';
import { eq } from 'drizzle-orm';
import type { Context } from 'hono';

import type { AppEnv } from '../context.js';
import { writeAuditLog } from '../services/audit.js';
import { compareStoredClientSecret } from './adapter.js';
import { clientIdFromTokenRequest, normalizeClientAuth } from './client-auth.js';
import { userinfoEndpoint } from './discovery.js';
import { loadPublishedSigningKeys } from './jwks.js';
import { looksLikeJwt, verifyAccessTokenJwt } from './jwt-verify.js';

export function prepareRevokeRequest(input: {
  readonly body: string;
  readonly authorization: string | undefined;
}): {
  readonly body: string;
  readonly authorization: string | undefined;
  readonly tokenTypeHint: 'refresh_token' | 'access_token' | undefined;
  readonly clientId: string | undefined;
  readonly token: string | undefined;
} {
  const normalized = normalizeClientAuth(input);
  const params = new URLSearchParams(normalized.body);
  const hint = params.get('token_type_hint');
  const token = params.get('token');
  return {
    body: normalized.body,
    authorization: normalized.authorization,
    tokenTypeHint: hint === 'refresh_token' || hint === 'access_token' ? hint : undefined,
    clientId: clientIdFromTokenRequest({
      body: normalized.body,
      authorization: normalized.authorization,
    }),
    token: token === null || token.length === 0 ? undefined : token,
  };
}

export async function revokeJwtAccessTokenIfPresented(
  c: Context<AppEnv>,
  prepared: ReturnType<typeof prepareRevokeRequest>,
): Promise<Response | undefined> {
  if (prepared.token === undefined || !looksLikeJwt(prepared.token)) {
    return undefined;
  }

  const authenticated = await authenticateRevokeClient(c, prepared);
  if (!authenticated.ok) {
    return authenticated.response;
  }

  const keys = await loadPublishedSigningKeys({
    db: c.get('db'),
    masterKeys: c.get('env').masterKeys,
    activeEncryptionKeyVersion: c.get('env').activeEncryptionKeyVersion,
    logger: c.get('logger'),
  });
  const verified = verifyAccessTokenJwt({
    token: prepared.token,
    keys,
    issuer: c.get('env').issuer,
    audience: userinfoEndpoint(c.get('env').issuer),
    ignoreTime: true,
  });
  if (verified.ok && verified.value.claims.client_id === authenticated.clientId) {
    await c.get('redis').del(`oidc:AccessToken:${hashOpaqueToken(verified.value.claims.jti)}`);
  }

  await auditRevokeOutcome(c, {
    statusCode: 200,
    tokenTypeHint: prepared.tokenTypeHint,
    clientId: authenticated.clientId,
  });
  c.header('Cache-Control', 'no-store');
  c.header('Pragma', 'no-cache');
  return c.body(null, 200);
}

export async function auditRevokeOutcome(
  c: Context<AppEnv>,
  input: {
    readonly statusCode: number;
    readonly tokenTypeHint: 'refresh_token' | 'access_token' | undefined;
    readonly clientId: string | undefined;
  },
): Promise<void> {
  if (input.statusCode !== 200) {
    return;
  }
  await writeAuditLog(
    c.get('db'),
    {
      ipAddress: c.get('clientIp'),
      userAgent: c.req.header('user-agent'),
      requestId: c.get('requestId'),
    },
    {
      eventType: 'oidc.token_revoked',
      outcome: 'success',
      metadata: input.tokenTypeHint === undefined ? {} : { tokenTypeHint: input.tokenTypeHint },
      clientId: input.clientId ?? null,
    },
    c.get('logger'),
  );
}

async function authenticateRevokeClient(
  c: Context<AppEnv>,
  prepared: ReturnType<typeof prepareRevokeRequest>,
): Promise<
  | { readonly ok: true; readonly clientId: string }
  | { readonly ok: false; readonly response: Response }
> {
  const clientId = prepared.clientId;
  if (clientId === undefined) {
    return { ok: false, response: invalidClient(c) };
  }
  const rows = await c
    .get('db')
    .select({
      clientId: oauthClients.clientId,
      clientType: oauthClients.clientType,
      status: oauthClients.status,
    })
    .from(oauthClients)
    .where(eq(oauthClients.clientId, clientId))
    .limit(1);
  const client = rows[0];
  if (client === undefined || client.status !== 'active') {
    return { ok: false, response: invalidClient(c) };
  }
  if (client.clientType === 'public') {
    return { ok: true, clientId: client.clientId };
  }
  const secret = clientSecretFromRequest(prepared);
  if (secret === undefined) {
    return { ok: false, response: invalidClient(c) };
  }
  const matches = await compareStoredClientSecret({
    db: c.get('db'),
    clientId: client.clientId,
    presented: secret,
    pepper: c.get('env').clientSecretPepper,
  });
  if (!matches) {
    return { ok: false, response: invalidClient(c) };
  }
  return { ok: true, clientId: client.clientId };
}

function clientSecretFromRequest(
  prepared: ReturnType<typeof prepareRevokeRequest>,
): string | undefined {
  const fromBasic = clientSecretFromBasic(prepared.authorization);
  if (fromBasic !== undefined) {
    return fromBasic;
  }
  const secret = new URLSearchParams(prepared.body).get('client_secret');
  if (secret === null || secret.length === 0) {
    return undefined;
  }
  return secret;
}

function clientSecretFromBasic(authorization: string | undefined): string | undefined {
  if (authorization === undefined) {
    return undefined;
  }
  const match = /^Basic\s+(\S+)$/i.exec(authorization.trim());
  const encoded = match?.[1];
  if (encoded === undefined) {
    return undefined;
  }
  try {
    const decoded = Buffer.from(encoded, 'base64').toString('utf8');
    const separator = decoded.indexOf(':');
    if (separator <= 0) {
      return undefined;
    }
    return decoded.slice(separator + 1);
  } catch {
    return undefined;
  }
}

function invalidClient(c: Context<AppEnv>): Response {
  c.header('WWW-Authenticate', 'Basic realm="authbase"');
  return c.json({ error: 'invalid_client' }, 401);
}
