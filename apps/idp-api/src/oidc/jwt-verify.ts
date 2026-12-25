import { createPublicKey, verify as verifySignature } from 'node:crypto';

import { AccessTokenClaimsSchema, JWT_TYP, type AccessTokenClaims } from '@authbase/contracts';

import type { LoadedSigningKey } from './jwks.js';

const ALLOWED_ALGS = new Set(['RS256', 'ES256']);

export interface VerifiedAccessToken {
  readonly claims: AccessTokenClaims;
  readonly kid: string;
  readonly alg: 'RS256' | 'ES256';
}

export interface JwtVerifyFailure {
  readonly ok: false;
}

export interface JwtVerifySuccess<T> {
  readonly ok: true;
  readonly value: T;
}

export type JwtVerifyResult<T> = JwtVerifySuccess<T> | JwtVerifyFailure;

interface JwtParts {
  readonly header: { readonly alg?: unknown; readonly typ?: unknown; readonly kid?: unknown };
  readonly payload: Record<string, unknown>;
  readonly signingInput: Buffer;
  readonly signature: Buffer;
}

/**
 * Verifies an AuthBase access token (`typ: at+jwt`) against published
 * `active` / `verify_only` keys. The algorithm is taken from the key, never
 * from an untrusted header beyond the whitelist check (`SEC` / O17).
 */
export function verifyAccessTokenJwt(input: {
  readonly token: string;
  readonly keys: readonly LoadedSigningKey[];
  readonly issuer: string;
  readonly audience: string;
  readonly nowSec?: number;
  readonly ignoreTime?: boolean;
}): JwtVerifyResult<VerifiedAccessToken> {
  const parts = parseJwt(input.token);
  if (parts === undefined) {
    return { ok: false };
  }
  if (parts.header.typ !== JWT_TYP.accessToken) {
    return { ok: false };
  }
  const verified = verifyWithPublishedKey(parts, input.keys);
  if (!verified.ok) {
    return verified;
  }
  const parsed = AccessTokenClaimsSchema.safeParse(parts.payload);
  if (!parsed.success) {
    return { ok: false };
  }
  const claims = parsed.data;
  const now = input.nowSec ?? Math.floor(Date.now() / 1000);
  if (claims.iss !== trimSlash(input.issuer)) {
    return { ok: false };
  }
  if (claims.aud !== input.audience) {
    return { ok: false };
  }
  if (input.ignoreTime !== true && (claims.exp <= now || claims.nbf > now)) {
    return { ok: false };
  }
  return { ok: true, value: { claims, kid: verified.value.kid, alg: verified.value.alg } };
}

export function looksLikeJwt(token: string): boolean {
  return token.split('.').length === 3;
}

export interface VerifiedIdTokenHint {
  readonly clientId: string;
  readonly subject: string;
  readonly sid: string | undefined;
  readonly expired: boolean;
}

/**
 * Validates `id_token_hint` for RP-initiated logout. Expired hints are accepted
 * when the signature, issuer and audience are otherwise valid.
 */
export function verifyIdTokenHint(input: {
  readonly token: string;
  readonly keys: readonly LoadedSigningKey[];
  readonly issuer: string;
  readonly nowSec?: number;
}): JwtVerifyResult<VerifiedIdTokenHint> {
  const parts = parseJwt(input.token);
  if (parts === undefined) {
    return { ok: false };
  }
  if (parts.header.typ !== undefined && parts.header.typ !== JWT_TYP.idToken) {
    return { ok: false };
  }
  const verified = verifyWithPublishedKey(parts, input.keys);
  if (!verified.ok) {
    return verified;
  }
  const iss = parts.payload.iss;
  const sub = parts.payload.sub;
  const aud = parts.payload.aud;
  if (typeof iss !== 'string' || iss !== trimSlash(input.issuer)) {
    return { ok: false };
  }
  if (typeof sub !== 'string' || sub.length === 0) {
    return { ok: false };
  }
  const clientId = audienceClientId(aud);
  if (clientId === undefined) {
    return { ok: false };
  }
  const now = input.nowSec ?? Math.floor(Date.now() / 1000);
  const exp = parts.payload.exp;
  const expired = typeof exp === 'number' && exp <= now;
  const sid = typeof parts.payload.sid === 'string' ? parts.payload.sid : undefined;
  return { ok: true, value: { clientId, subject: sub, sid, expired } };
}

function verifyWithPublishedKey(
  parts: JwtParts,
  keys: readonly LoadedSigningKey[],
): JwtVerifyResult<{ kid: string; alg: 'RS256' | 'ES256' }> {
  const kid = parts.header.kid;
  const headerAlg = parts.header.alg;
  if (typeof kid !== 'string' || kid.length === 0) {
    return { ok: false };
  }
  if (typeof headerAlg !== 'string' || !ALLOWED_ALGS.has(headerAlg)) {
    return { ok: false };
  }
  const key = keys.find(
    (candidate) =>
      candidate.kid === kid &&
      (candidate.status === 'active' || candidate.status === 'verify_only'),
  );
  if (key === undefined) {
    return { ok: false };
  }
  if (key.publicJwk.alg !== headerAlg) {
    return { ok: false };
  }
  if (!verifyJwtSignature(parts, key)) {
    return { ok: false };
  }
  return { ok: true, value: { kid: key.kid, alg: key.publicJwk.alg } };
}

function verifyJwtSignature(parts: JwtParts, key: LoadedSigningKey): boolean {
  try {
    const publicKey = createPublicKey({
      key: key.publicJwk as unknown as Record<string, unknown>,
      format: 'jwk',
    });
    if (key.publicJwk.alg === 'RS256') {
      return verifySignature('RSA-SHA256', parts.signingInput, publicKey, parts.signature);
    }
    return verifySignature(
      'SHA256',
      parts.signingInput,
      { key: publicKey, dsaEncoding: 'ieee-p1363' },
      parts.signature,
    );
  } catch {
    return false;
  }
}

function parseJwt(token: string): JwtParts | undefined {
  const segments = token.split('.');
  if (segments.length !== 3) {
    return undefined;
  }
  const [headerPart, payloadPart, signaturePart] = segments;
  if (
    headerPart === undefined ||
    payloadPart === undefined ||
    signaturePart === undefined ||
    headerPart.length === 0 ||
    payloadPart.length === 0 ||
    signaturePart.length === 0
  ) {
    return undefined;
  }
  try {
    const header = JSON.parse(Buffer.from(headerPart, 'base64url').toString('utf8')) as unknown;
    const payload = JSON.parse(Buffer.from(payloadPart, 'base64url').toString('utf8')) as unknown;
    if (!isRecord(header) || !isRecord(payload)) {
      return undefined;
    }
    return {
      header,
      payload,
      signingInput: Buffer.from(`${headerPart}.${payloadPart}`, 'utf8'),
      signature: Buffer.from(signaturePart, 'base64url'),
    };
  } catch {
    return undefined;
  }
}

function audienceClientId(aud: unknown): string | undefined {
  if (typeof aud === 'string' && aud.length > 0) {
    return aud;
  }
  if (Array.isArray(aud) && aud.length === 1 && typeof aud[0] === 'string' && aud[0].length > 0) {
    return aud[0];
  }
  return undefined;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function trimSlash(issuer: string): string {
  return issuer.endsWith('/') ? issuer.slice(0, -1) : issuer;
}
