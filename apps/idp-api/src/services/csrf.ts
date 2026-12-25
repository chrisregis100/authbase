import { createHmac } from 'node:crypto';

import { constantTimeEqual, generateOpaqueToken } from '@authbase/crypto';
import type { Redis } from 'ioredis';

import { CSRF_TTL_SEC } from '../http/cookies.js';

export interface CsrfTokenRecord {
  readonly sessionId?: string;
  readonly issuedAt: number;
}

export function issueCsrfToken(options: {
  readonly secrets: readonly string[];
  readonly sessionId?: string;
  readonly nowMs?: number;
}): { token: string; tokenId: string; record: CsrfTokenRecord } {
  const secret = options.secrets[0];
  if (secret === undefined) {
    throw new Error('missing cookie signing secret');
  }
  const tokenId = generateOpaqueToken();
  const issuedAt = options.nowMs ?? Date.now();
  const payload = encodePayload(tokenId, options.sessionId ?? '', issuedAt);
  const token = `${payload}.${sign(secret, payload)}`;
  return {
    token,
    tokenId,
    record: {
      issuedAt,
      ...(options.sessionId !== undefined ? { sessionId: options.sessionId } : {}),
    },
  };
}

export function parseCsrfToken(
  token: string,
  secrets: readonly string[],
): { tokenId: string; sessionId: string; issuedAt: number } | undefined {
  const lastDot = token.lastIndexOf('.');
  if (lastDot <= 0 || lastDot === token.length - 1) {
    return undefined;
  }
  const payload = token.slice(0, lastDot);
  const signature = token.slice(lastDot + 1);
  if (payload.length === 0 || signature.length === 0) {
    return undefined;
  }
  const valid = secrets.some((secret) => constantTimeEqual(sign(secret, payload), signature));
  if (!valid) {
    return undefined;
  }
  const parts = payload.split('.');
  if (parts.length !== 3) {
    return undefined;
  }
  const [tokenId, sessionId, issuedAtRaw] = parts;
  if (tokenId === undefined || sessionId === undefined || issuedAtRaw === undefined) {
    return undefined;
  }
  const issuedAt = Number(issuedAtRaw);
  if (!Number.isFinite(issuedAt)) {
    return undefined;
  }
  return { tokenId, sessionId, issuedAt };
}

export async function storeCsrfToken(
  redis: Redis,
  tokenId: string,
  record: CsrfTokenRecord,
  ttlSec: number = CSRF_TTL_SEC,
): Promise<void> {
  await redis.set(`csrf:${tokenId}`, JSON.stringify(record), 'EX', ttlSec);
}

export async function readCsrfToken(
  redis: Redis,
  tokenId: string,
): Promise<CsrfTokenRecord | undefined> {
  const raw = await redis.get(`csrf:${tokenId}`);
  if (raw === null) {
    return undefined;
  }
  try {
    const parsed: unknown = JSON.parse(raw);
    if (typeof parsed !== 'object' || parsed === null) {
      return undefined;
    }
    const issuedAt = 'issuedAt' in parsed ? parsed.issuedAt : undefined;
    if (typeof issuedAt !== 'number') {
      return undefined;
    }
    const sessionId = 'sessionId' in parsed ? parsed.sessionId : undefined;
    return {
      issuedAt,
      ...(typeof sessionId === 'string' ? { sessionId } : {}),
    };
  } catch {
    return undefined;
  }
}

export function csrfTokensMatch(cookieToken: string, headerToken: string): boolean {
  if (cookieToken.length === 0 || headerToken.length === 0) {
    return false;
  }
  return constantTimeEqual(cookieToken, headerToken);
}

export function originAllowed(
  publicOrigin: string,
  originHeader: string | undefined,
  refererHeader: string | undefined,
): boolean {
  if (originHeader !== undefined && originHeader.length > 0) {
    return originHeader === publicOrigin;
  }
  if (refererHeader === undefined || refererHeader.length === 0) {
    return false;
  }
  try {
    return new URL(refererHeader).origin === publicOrigin;
  } catch {
    return false;
  }
}

function encodePayload(tokenId: string, sessionId: string, issuedAt: number): string {
  return `${tokenId}.${sessionId}.${issuedAt}`;
}

function sign(secret: string, payload: string): string {
  return createHmac('sha256', secret).update(payload, 'utf8').digest('base64url');
}
