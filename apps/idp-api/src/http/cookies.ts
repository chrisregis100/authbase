import { COOKIE_NAMES } from '@authbase/contracts';
import type { Context } from 'hono';
import { deleteCookie, getCookie, setCookie } from 'hono/cookie';

import type { AppEnv } from '../context.js';

export const SESSION_TTL_SEC = 7 * 24 * 60 * 60;
export const SESSION_REMEMBER_TTL_SEC = 14 * 24 * 60 * 60;
export const SESSION_ABSOLUTE_TTL_SEC = 30 * 24 * 60 * 60;
export const CSRF_TTL_SEC = 60 * 60;

export interface CookieNames {
  readonly session: string;
  readonly csrf: string;
}

export function cookieNames(cookieSecure: boolean): CookieNames {
  return cookieSecure ? COOKIE_NAMES.secure : COOKIE_NAMES.insecure;
}

export function readSessionToken(c: Context<AppEnv>): string | undefined {
  const value = getCookie(c, cookieNames(c.get('env').cookieSecure).session);
  return emptyToUndefined(value);
}

export function readCsrfCookie(c: Context<AppEnv>): string | undefined {
  const value = getCookie(c, cookieNames(c.get('env').cookieSecure).csrf);
  return emptyToUndefined(value);
}

export function setSessionCookie(c: Context<AppEnv>, token: string, maxAgeSec: number): void {
  const env = c.get('env');
  setCookie(c, cookieNames(env.cookieSecure).session, token, {
    httpOnly: true,
    secure: env.cookieSecure,
    sameSite: 'Lax',
    path: '/',
    maxAge: maxAgeSec,
  });
}

export function clearSessionCookie(c: Context<AppEnv>): void {
  const env = c.get('env');
  deleteCookie(c, cookieNames(env.cookieSecure).session, {
    httpOnly: true,
    secure: env.cookieSecure,
    sameSite: 'Lax',
    path: '/',
  });
}

export function setCsrfCookie(c: Context<AppEnv>, token: string): void {
  const env = c.get('env');
  setCookie(c, cookieNames(env.cookieSecure).csrf, token, {
    httpOnly: false,
    secure: env.cookieSecure,
    sameSite: 'Lax',
    path: '/',
    maxAge: CSRF_TTL_SEC,
  });
}

function emptyToUndefined(value: string | undefined): string | undefined {
  if (value === undefined || value.length === 0) {
    return undefined;
  }
  return value;
}
