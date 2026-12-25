import type { Database } from '@authbase/db';
import type { Redis } from 'ioredis';
import type { ServerResponse } from 'node:http';

import { loadSessionByToken } from '../services/session.js';
import { oidcCookieNames } from './cookies.js';

/**
 * Drops a provider-generated session cookie unless it is an active AuthBase
 * session token. The engine must not mint `__Host-authbase_sid`.
 */
export async function stripUnknownSessionCookies(input: {
  readonly outgoing: ServerResponse;
  readonly cookieSecure: boolean;
  readonly db: Database;
  readonly redis: Redis;
}): Promise<void> {
  const header = input.outgoing.getHeader('set-cookie');
  if (header === undefined) {
    return;
  }
  const cookies = Array.isArray(header) ? header : [String(header)];
  const sessionName = oidcCookieNames(input.cookieSecure).session;
  const kept: string[] = [];
  for (const cookie of cookies) {
    const value = cookieValue(cookie, sessionName);
    if (value === undefined) {
      kept.push(cookie);
      continue;
    }
    if (value.length === 0) {
      kept.push(cookie);
      continue;
    }
    const loaded = await loadSessionByToken({
      db: input.db,
      redis: input.redis,
      token: value,
    });
    if (loaded !== undefined) {
      kept.push(cookie);
    }
  }
  if (kept.length === 0) {
    input.outgoing.removeHeader('set-cookie');
    return;
  }
  input.outgoing.setHeader('set-cookie', kept);
}

function cookieValue(header: string, name: string): string | undefined {
  const [pair] = header.split(';');
  if (pair === undefined) {
    return undefined;
  }
  const separator = pair.indexOf('=');
  if (separator === -1) {
    return undefined;
  }
  if (pair.slice(0, separator).trim() !== name) {
    return undefined;
  }
  return pair.slice(separator + 1);
}
