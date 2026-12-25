import { parseScopeParameter } from '@authbase/contracts';
import { hashOpaqueToken } from '@authbase/crypto';
import type { Context } from 'hono';
import type { Redis } from 'ioredis';

import type { AppEnv } from '../context.js';
import { ApiRequestError } from '../http/api-error.js';
import { writeAuditLog } from '../services/audit.js';
import { consumeRateLimit, rateLimitHeaders } from '../services/rate-limit.js';
import { clientIdFromTokenRequest, normalizeClientAuth } from './client-auth.js';
import {
  isGrantRevoked,
  markGrantRevokeReason,
  readConsumedCodeGrant,
  revokeGrantArtifacts,
} from './grant-revoke.js';
import {
  applyAuthorizationCodeReuse,
  detectAuthorizationCodeReuse,
  markRefreshRotated,
} from './token-security.js';

const TOKEN_LIMIT = { limit: 60, windowMs: 60_000 };
const TOKEN_LOCK_TTL_SEC = 60;
const TOKEN_LOCK_WAIT_MS = 30_000;

export interface TokenRequestSnapshot {
  readonly body: string;
  readonly authorization: string | undefined;
  readonly grantType: string | undefined;
  readonly code: string | undefined;
  readonly refreshToken: string | undefined;
  readonly clientId: string | undefined;
}

export async function prepareTokenRequest(
  c: Context<AppEnv>,
  rawBody: string,
): Promise<TokenRequestSnapshot> {
  const normalized = normalizeClientAuth({
    body: rawBody,
    authorization: c.req.header('authorization'),
  });
  const params = new URLSearchParams(normalized.body);
  const clientId = clientIdFromTokenRequest({
    body: normalized.body,
    authorization: normalized.authorization,
  });
  await enforceTokenRateLimit(c, clientId);
  return {
    body: normalized.body,
    authorization: normalized.authorization,
    grantType: emptyToUndefined(params.get('grant_type')),
    code: emptyToUndefined(params.get('code')),
    refreshToken: emptyToUndefined(params.get('refresh_token')),
    clientId,
  };
}

export async function noteCodeReuseIfNeeded(
  c: Context<AppEnv>,
  snapshot: TokenRequestSnapshot,
): Promise<void> {
  if (snapshot.grantType !== 'authorization_code' || snapshot.code === undefined) {
    return;
  }
  const detected = await detectAuthorizationCodeReuse({
    db: c.get('db'),
    redis: c.get('redis'),
    code: snapshot.code,
  });
  if (!detected.reused) {
    return;
  }
  if (detected.grantId !== undefined) {
    await markGrantRevokeReason(c.get('redis'), detected.grantId, 'code_reuse_detected');
  }
  await applyAuthorizationCodeReuse({
    db: c.get('db'),
    redis: c.get('redis'),
    code: snapshot.code,
    grantId: detected.grantId,
  });
}

export function tokenEndpointLockId(snapshot: TokenRequestSnapshot): string | undefined {
  if (snapshot.grantType === 'authorization_code' && snapshot.code !== undefined) {
    return hashOpaqueToken(snapshot.code);
  }
  if (snapshot.grantType === 'refresh_token' && snapshot.refreshToken !== undefined) {
    return hashOpaqueToken(snapshot.refreshToken);
  }
  return undefined;
}

export async function withTokenEndpointLock<T>(
  redis: Redis,
  lockId: string,
  run: () => Promise<T>,
): Promise<T> {
  const key = `oidc:token-lock:${lockId}`;
  const token = `${Date.now()}-${Math.random().toString(16).slice(2)}`;
  const deadline = Date.now() + TOKEN_LOCK_WAIT_MS;
  while (Date.now() < deadline) {
    const acquired = await redis.set(key, token, 'EX', TOKEN_LOCK_TTL_SEC, 'NX');
    if (acquired === 'OK') {
      try {
        return await run();
      } finally {
        const current = await redis.get(key);
        if (current === token) {
          await redis.del(key);
        }
      }
    }
    await sleep(25);
  }
  throw new ApiRequestError('SERVICE_UNAVAILABLE');
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => {
    setTimeout(resolve, ms);
  });
}

export async function auditTokenOutcome(
  c: Context<AppEnv>,
  snapshot: TokenRequestSnapshot,
  response: { readonly statusCode: number; readonly body: string },
): Promise<void> {
  if (snapshot.grantType === 'authorization_code' && snapshot.code !== undefined) {
    const detected = await detectAuthorizationCodeReuse({
      db: c.get('db'),
      redis: c.get('redis'),
      code: snapshot.code,
    });
    if (response.statusCode >= 400 && detected.reused) {
      await writeAuditLog(
        c.get('db'),
        auditContext(c),
        {
          eventType: 'oidc.code_reuse_blocked',
          outcome: 'denied',
          metadata: { revokedRelatedTokens: true },
          clientId: snapshot.clientId ?? null,
        },
        c.get('logger'),
      );
      return;
    }
  }

  if (response.statusCode === 200) {
    await revokeIfGrantTombstoned(c, snapshot);
  }

  if (response.statusCode !== 200) {
    return;
  }
  const payload = parseJson(response.body);
  if (payload === undefined) {
    return;
  }

  if (snapshot.grantType === 'authorization_code') {
    const scopes = parseScopeParameter(
      typeof payload.scope === 'string' ? payload.scope : 'openid',
    );
    await writeAuditLog(
      c.get('db'),
      auditContext(c),
      {
        eventType: 'oidc.code_exchanged',
        outcome: 'success',
        metadata: {
          scopes,
          issuedRefreshToken: typeof payload.refresh_token === 'string',
        },
        clientId: snapshot.clientId ?? null,
      },
      c.get('logger'),
    );
    return;
  }

  if (snapshot.grantType === 'refresh_token' && snapshot.refreshToken !== undefined) {
    const rotated = await markRefreshRotated({
      db: c.get('db'),
      previousToken: snapshot.refreshToken,
      nextToken: typeof payload.refresh_token === 'string' ? payload.refresh_token : undefined,
    });
    if (rotated === undefined) {
      return;
    }
    await writeAuditLog(
      c.get('db'),
      auditContext(c),
      {
        eventType: 'oidc.token_refreshed',
        outcome: 'success',
        metadata: { familyId: rotated.familyId, scopes: rotated.scopes },
        clientId: snapshot.clientId ?? null,
      },
      c.get('logger'),
    );
  }
}

async function revokeIfGrantTombstoned(
  c: Context<AppEnv>,
  snapshot: TokenRequestSnapshot,
): Promise<void> {
  if (snapshot.grantType !== 'authorization_code' || snapshot.code === undefined) {
    return;
  }
  const grantId = await readConsumedCodeGrant(c.get('redis'), hashOpaqueToken(snapshot.code));
  if (grantId === undefined || !(await isGrantRevoked(c.get('redis'), grantId))) {
    return;
  }
  await revokeGrantArtifacts({
    db: c.get('db'),
    redis: c.get('redis'),
    grantId,
    reason: 'code_reuse_detected',
  });
}

async function enforceTokenRateLimit(
  c: Context<AppEnv>,
  clientId: string | undefined,
): Promise<void> {
  const result = await consumeRateLimit(c.get('redis'), {
    key: `rl:oauth_token:${clientId ?? 'unknown'}:${c.get('clientIp')}`,
    limit: TOKEN_LIMIT.limit,
    windowMs: TOKEN_LIMIT.windowMs,
  });
  if (!result.allowed) {
    throw new ApiRequestError('RATE_LIMITED', { headers: rateLimitHeaders(result) });
  }
}

function auditContext(c: Context<AppEnv>) {
  return {
    ipAddress: c.get('clientIp'),
    userAgent: c.req.header('user-agent'),
    requestId: c.get('requestId'),
  };
}

function parseJson(body: string): Record<string, unknown> | undefined {
  try {
    const parsed: unknown = JSON.parse(body);
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
      return undefined;
    }
    return parsed as Record<string, unknown>;
  } catch {
    return undefined;
  }
}

function emptyToUndefined(value: string | null): string | undefined {
  if (value === null || value.length === 0) {
    return undefined;
  }
  return value;
}
