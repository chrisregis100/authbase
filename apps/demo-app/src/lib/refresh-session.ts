import { createHash } from 'node:crypto';

import { AuthBaseError } from '@authbase/sdk';
import type { AuthBaseClient, AuthBaseTokens, AuthBaseUserClaims } from '@authbase/sdk';
import type { SessionPayload } from '@authbase/sdk/next';

import { buildSessionPayload } from './rp-session';

const ROTATION_GRACE_MS = 30_000;
const LOGOUT_GRACE_MS = 60_000;
const POST_ROTATION_ERROR_CODES = new Set([
  'INVALID_TOKEN_RESPONSE',
  'INVALID_ID_TOKEN',
  'INVALID_ACCESS_TOKEN',
]);

export type RefreshOutcome =
  { kind: 'ok'; payload: SessionPayload } | { kind: 'invalid_grant' } | { kind: 'transient' };

interface CachedRefresh {
  readonly payload: SessionPayload;
  readonly expiresAtMs: number;
}

const inflight = new Map<string, Promise<RefreshOutcome>>();
const recentRotations = new Map<string, CachedRefresh>();
const loggedOutSids = new Map<string, number>();
const loggedOutRefreshTokens = new Map<string, number>();

export async function refreshDemoSession(input: {
  client: AuthBaseClient;
  refreshToken: string;
  user: AuthBaseUserClaims;
}): Promise<RefreshOutcome> {
  pruneExpiredState();
  if (isRefreshTokenLoggedOut(input.refreshToken) || isSessionLoggedOut(input.user.sid)) {
    return { kind: 'invalid_grant' };
  }

  const key = hashToken(input.refreshToken);
  const cached = readRecentRotation(key);
  if (cached !== undefined) {
    if (
      isRefreshTokenLoggedOut(input.refreshToken) ||
      isSessionLoggedOut(cached.user.sid) ||
      (cached.tokens.refreshToken !== undefined &&
        isRefreshTokenLoggedOut(cached.tokens.refreshToken))
    ) {
      return { kind: 'invalid_grant' };
    }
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

export function markSessionLoggedOut(sid: string, refreshToken?: string): void {
  pruneExpiredState();
  loggedOutSids.set(sid, Date.now() + LOGOUT_GRACE_MS);
  if (refreshToken !== undefined && refreshToken !== '') {
    loggedOutRefreshTokens.set(hashToken(refreshToken), Date.now() + LOGOUT_GRACE_MS);
  }
  for (const [key, cached] of recentRotations) {
    if (cached.payload.user.sid === sid) {
      if (cached.payload.tokens.refreshToken !== undefined) {
        loggedOutRefreshTokens.set(
          hashToken(cached.payload.tokens.refreshToken),
          Date.now() + LOGOUT_GRACE_MS,
        );
      }
      recentRotations.delete(key);
    }
  }
}

export function clearSessionLoggedOut(sid: string): void {
  loggedOutSids.delete(sid);
}

export function isRefreshTokenLoggedOut(refreshToken: string): boolean {
  const key = hashToken(refreshToken);
  const expiresAtMs = loggedOutRefreshTokens.get(key);
  if (expiresAtMs === undefined) {
    return false;
  }
  if (expiresAtMs <= Date.now()) {
    loggedOutRefreshTokens.delete(key);
    return false;
  }
  return true;
}

export function isSessionLoggedOut(sid: string): boolean {
  const expiresAtMs = loggedOutSids.get(sid);
  if (expiresAtMs === undefined) {
    return false;
  }
  if (expiresAtMs <= Date.now()) {
    loggedOutSids.delete(sid);
    return false;
  }
  return true;
}

export function resetRefreshStateForTests(): void {
  inflight.clear();
  recentRotations.clear();
  loggedOutSids.clear();
  loggedOutRefreshTokens.clear();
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
    if (
      reused !== undefined &&
      !isSessionLoggedOut(reused.user.sid) &&
      (reused.tokens.refreshToken === undefined ||
        !isRefreshTokenLoggedOut(reused.tokens.refreshToken))
    ) {
      return { kind: 'ok', payload: reused };
    }
    if (isInvalidGrant(error) || isPostRotationFailure(error)) {
      return { kind: 'invalid_grant' };
    }
    return { kind: 'transient' };
  }

  if (isRefreshTokenLoggedOut(input.refreshToken) || isSessionLoggedOut(input.user.sid)) {
    return { kind: 'invalid_grant' };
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

  if (
    isRefreshTokenLoggedOut(input.refreshToken) ||
    isSessionLoggedOut(input.user.sid) ||
    (tokens.refreshToken !== undefined && isRefreshTokenLoggedOut(tokens.refreshToken))
  ) {
    return { kind: 'invalid_grant' };
  }

  const payload = buildSessionPayload(tokens, user, nowSec);
  recentRotations.set(key, { payload, expiresAtMs: Date.now() + ROTATION_GRACE_MS });
  pruneExpiredState();
  return { kind: 'ok', payload };
}

function isInvalidGrant(error: unknown): boolean {
  return error instanceof AuthBaseError && error.oauthError === 'invalid_grant';
}

function isPostRotationFailure(error: unknown): boolean {
  return error instanceof AuthBaseError && POST_ROTATION_ERROR_CODES.has(error.code);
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

function pruneExpiredState(): void {
  const now = Date.now();
  for (const [key, cached] of recentRotations) {
    if (cached.expiresAtMs <= now) {
      recentRotations.delete(key);
    }
  }
  for (const [sid, expiresAtMs] of loggedOutSids) {
    if (expiresAtMs <= now) {
      loggedOutSids.delete(sid);
    }
  }
  for (const [key, expiresAtMs] of loggedOutRefreshTokens) {
    if (expiresAtMs <= now) {
      loggedOutRefreshTokens.delete(key);
    }
  }
}
