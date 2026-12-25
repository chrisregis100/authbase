import { createHash } from 'node:crypto';

import type { AuthBaseTokens, AuthBaseUserClaims } from '@authbase/sdk';
import { encryptCookieValue, parseCookieHeader, sessionCookieName } from '@authbase/sdk/next';
import type { SessionPayload } from '@authbase/sdk/next';

const SESSION_TTL_SEC = 14 * 24 * 60 * 60;
const MAX_COOKIE_CHUNK_LENGTH = 3500;

export function sessionEncryptionKey(sessionSecret: string): Buffer {
  return createHash('sha256').update(sessionSecret, 'utf8').digest();
}

export function buildSessionPayload(
  tokens: AuthBaseTokens,
  user: AuthBaseUserClaims,
  nowSec: number,
): SessionPayload {
  return {
    tokens,
    user,
    exp: nowSec + (tokens.refreshToken === undefined ? tokens.expiresIn : SESSION_TTL_SEC),
  };
}

export function writeSessionCookies(input: {
  requestUrl: string;
  cookiePrefix: string;
  sessionSecret: string;
  payload: SessionPayload;
  cookieHeader: string | null;
}): string[] {
  const name = sessionCookieName(input.cookiePrefix, input.requestUrl);
  const secure = name.startsWith('__Host-');
  const envelope = encryptCookieValue(
    JSON.stringify(input.payload),
    sessionEncryptionKey(input.sessionSecret),
    name,
  );
  const maxAge = Math.max(0, input.payload.exp - Math.floor(Date.now() / 1000));
  return [
    ...clearSessionCookieNames(name, input.cookieHeader).map((cookieName) =>
      serializeCookie(cookieName, '', secure, 0),
    ),
    ...chunkCookieValue(name, envelope).map((chunk) =>
      serializeCookie(chunk.name, chunk.value, secure, maxAge),
    ),
  ];
}

export function clearSessionCookies(input: {
  requestUrl: string;
  cookiePrefix: string;
  cookieHeader: string | null;
}): string[] {
  const preferred = sessionCookieName(input.cookiePrefix, input.requestUrl);
  const alternate = preferred.startsWith('__Host-')
    ? preferred.slice('__Host-'.length)
    : `__Host-${preferred}`;
  return [preferred, alternate].flatMap((name) =>
    clearSessionCookieNames(name, input.cookieHeader).map((cookieName) =>
      serializeCookie(cookieName, '', cookieName.startsWith('__Host-'), 0),
    ),
  );
}

function chunkCookieValue(name: string, value: string): Array<{ name: string; value: string }> {
  if (value.length <= MAX_COOKIE_CHUNK_LENGTH) {
    return [{ name, value }];
  }
  const chunks: Array<{ name: string; value: string }> = [];
  const count = Math.ceil(value.length / MAX_COOKIE_CHUNK_LENGTH);
  chunks.push({ name: `${name}.n`, value: String(count) });
  for (let index = 0; index < count; index += 1) {
    chunks.push({
      name: `${name}.${index}`,
      value: value.slice(index * MAX_COOKIE_CHUNK_LENGTH, (index + 1) * MAX_COOKIE_CHUNK_LENGTH),
    });
  }
  return chunks;
}

function clearSessionCookieNames(name: string, cookieHeader: string | null): string[] {
  const names = new Set<string>([name, `${name}.n`]);
  for (let index = 0; index < 20; index += 1) {
    names.add(`${name}.${index}`);
  }
  for (const existing of parseCookieHeader(cookieHeader).keys()) {
    if (existing === name || existing.startsWith(`${name}.`)) {
      names.add(existing);
    }
  }
  return [...names];
}

function serializeCookie(name: string, value: string, secure: boolean, maxAge: number): string {
  const segments = [`${name}=${value}`, 'Path=/', `Max-Age=${maxAge}`, 'SameSite=Lax', 'HttpOnly'];
  if (secure) {
    segments.push('Secure');
  }
  return segments.join('; ');
}
