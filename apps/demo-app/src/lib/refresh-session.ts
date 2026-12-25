import { createHash } from 'node:crypto';

import { AuthBaseError } from '@authbase/sdk';
import type { AuthBaseClient, AuthBaseTokens, AuthBaseUserClaims } from '@authbase/sdk';
import type { SessionPayload } from '@authbase/sdk/next';

import { buildSessionPayload } from './rp-session';

const ROTATION_GRACE_MS = 30_000;

export type RefreshOutcome =
  { kind: 'ok'; payload: SessionPayload } | { kind: 'invalid_grant' } | { kind: 'transient' };

interface CachedRefresh {
  readonly payload: SessionPayload;
  readonly expiresAtMs: number;
}

const inflight = new Map<string, Promise<RefreshOutcome>>();
const recentRotations = new Map<string, CachedRefresh>();

export async function refreshDemoSession(input: {
  client: AuthBaseClient;
  refreshToken: string;
  user: AuthBaseUserClaims;
}): Promise<RefreshOutcome> {
  const key = hashToken(input.refreshToken);
  const cached = readRecentRotation(key);
  if (cached !== undefined) {
    return { kind: 'ok', payload: cached };
  }

  const pending = inflight.get(key);
  if (pending !== undefined) {
    return pending;
  }

  const work = rotateSession(input, key).finally(() => {
    if (inflight.get(key) === work) {
      inflight.delete(key);
    }
  });
  inflight.set(key, work);
  return work;
}

export function resetRefreshStateForTests(): void {
  inflight.clear();
  recentRotations.clear();
}

async function rotateSession(
  input: {
    client: AuthBaseClient;
    refreshToken: string;
    user: AuthBaseUserClaims;
  },
  key: string,
): Promise<RefreshOutcome> {
  let tokens: AuthBaseTokens;
  try {
    tokens = await input.client.refreshTokens(input.refreshToken);
  } catch (error) {
    const reused = readRecentRotation(key);
    if (reused !== undefined) {
      return { kind: 'ok', payload: reused };
    }
    if (isInvalidGrant(error)) {
      return { kind: 'invalid_grant' };
    }
    return { kind: 'transient' };
  }

  const nowSec = Math.floor(Date.now() / 1000);
  let user = input.user;
  try {
    await input.client.verifyAccessToken(tokens.accessToken);
    user = await input.client.verifyIdToken(tokens.idToken);
  } catch {
    // The refresh token has already rotated. Keep the new tokens even if
    // verification is temporarily unavailable.
  }

  const payload = buildSessionPayload(tokens, user, nowSec);
  recentRotations.set(key, { payload, expiresAtMs: Date.now() + ROTATION_GRACE_MS });
  return { kind: 'ok', payload };
}

function isInvalidGrant(error: unknown): boolean {
  return error instanceof AuthBaseError && error.oauthError === 'invalid_grant';
}

function hashToken(token: string): string {
  return createHash('sha256').update(token, 'utf8').digest('hex');
}

function readRecentRotation(key: string): SessionPayload | undefined {
  const cached = recentRotations.get(key);
  if (cached === undefined) {
    return undefined;
  }
  if (cached.expiresAtMs <= Date.now()) {
    recentRotations.delete(key);
    return undefined;
  }
  return cached.payload;
}
