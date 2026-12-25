import { AuthBaseError } from '../errors.js';
import type { AuthBaseUserClaims } from '../types.js';
import {
  assertSessionSecret,
  cookieBaseName,
  decryptCookieValue,
  parseCookieHeader,
  readChunkedCookie,
  shouldUseSecureCookies,
} from './cookies.js';
import { parseSessionPayload } from './payloads.js';
import type { SessionPayload } from './payloads.js';

export interface CookieReader {
  get(name: string): { value: string } | undefined;
}

export interface GetServerSessionOptions {
  sessionSecret: string;
  cookiePrefix?: string;
  cookies?: CookieReader | Promise<CookieReader>;
  request?: Request;
  secureCookies?: boolean;
}

const DEFAULT_COOKIE_PREFIX = 'authbase_rp_';

async function readCookieMap(options: GetServerSessionOptions): Promise<Map<string, string>> {
  if (options.cookies !== undefined) {
    const store = await options.cookies;
    const cookies = new Map<string, string>();
    const prefix = options.cookiePrefix ?? DEFAULT_COOKIE_PREFIX;
    const names: string[] = [];
    for (const sessionName of sessionCookieCandidates(prefix, options)) {
      names.push(sessionName, `${sessionName}.n`);
      for (let index = 0; index < 20; index += 1) {
        names.push(`${sessionName}.${index}`);
      }
    }
    for (const name of names) {
      const entry = store.get(name);
      if (entry !== undefined) {
        cookies.set(name, entry.value);
      }
    }
    return cookies;
  }
  if (options.request !== undefined) {
    return parseCookieHeader(options.request.headers.get('cookie'));
  }
  throw new AuthBaseError(
    'INVALID_CONFIG',
    'getServerSession requires cookies or a Request with a Cookie header',
  );
}

export async function readSessionFromCookies(
  options: GetServerSessionOptions,
): Promise<SessionPayload | null> {
  const key = assertSessionSecret(options.sessionSecret);
  const prefix = options.cookiePrefix ?? DEFAULT_COOKIE_PREFIX;
  const cookies = await readCookieMap(options);
  const candidateNames = sessionCookieCandidates(prefix, options);
  for (const sessionName of candidateNames) {
    const envelope = readChunkedCookie(cookies, sessionName);
    if (envelope === undefined) {
      continue;
    }
    try {
      const plaintext = decryptCookieValue(envelope, key, sessionName);
      return parseSessionPayload(plaintext, Math.floor(Date.now() / 1000));
    } catch {
      // Try the alternate cookie name before giving up.
    }
  }
  return null;
}

function sessionCookieCandidates(prefix: string, options: GetServerSessionOptions): string[] {
  if (options.secureCookies !== undefined) {
    return [cookieBaseName(prefix, 'session', options.secureCookies)];
  }
  if (options.request !== undefined) {
    const secure = shouldUseSecureCookies(options.request.url);
    return [cookieBaseName(prefix, 'session', secure), cookieBaseName(prefix, 'session', !secure)];
  }
  return [cookieBaseName(prefix, 'session', true), cookieBaseName(prefix, 'session', false)];
}

/**
 * Reads the local RP session from an encrypted HttpOnly cookie. Tokens stay on the server:
 * this helper never writes to `localStorage`.
 */
export async function getServerSession(
  options: GetServerSessionOptions,
): Promise<(SessionPayload & { user: AuthBaseUserClaims }) | null> {
  return readSessionFromCookies(options);
}
