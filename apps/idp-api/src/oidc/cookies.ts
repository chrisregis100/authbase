import { COOKIE_NAMES } from '@authbase/contracts';
import { constantTimeEqual } from '@authbase/crypto';
import { createHmac } from 'node:crypto';

export interface OidcCookieNames {
  readonly session: string;
  readonly interaction: string;
  readonly csrf: string;
  readonly resume: string;
}

export function oidcCookieNames(cookieSecure: boolean): OidcCookieNames {
  return cookieSecure ? COOKIE_NAMES.secure : COOKIE_NAMES.insecure;
}

/** Cookie header occurrences of `name`, in order, including duplicates. */
export function cookieOccurrences(header: string | undefined, name: string): string[] {
  if (header === undefined || header.length === 0) {
    return [];
  }
  const values: string[] = [];
  for (const part of header.split(';')) {
    const trimmed = part.trim();
    if (trimmed.length === 0) {
      continue;
    }
    const separator = trimmed.indexOf('=');
    if (separator === -1) {
      continue;
    }
    if (trimmed.slice(0, separator) === name) {
      values.push(trimmed.slice(separator + 1));
    }
  }
  return values;
}

/**
 * Verifies a Keygrip (`sha1` / url-safe base64) signature used by `oidc-provider`
 * short cookies and returns the unsigned payload.
 */
export function unsignCookieValue(raw: string, secrets: readonly string[]): string | undefined {
  const separator = raw.lastIndexOf('.');
  if (separator <= 0 || separator === raw.length - 1) {
    return undefined;
  }
  const value = raw.slice(0, separator);
  const digest = raw.slice(separator + 1);
  for (const secret of secrets) {
    if (constantTimeEqual(digest, signCookieValue(value, secret))) {
      return value;
    }
  }
  return undefined;
}

export function signCookieValue(value: string, secret: string): string {
  return createHmac('sha1', secret)
    .update(value)
    .digest('base64')
    .replaceAll('/', '_')
    .replaceAll('+', '-')
    .replaceAll('=', '');
}

export function signedCookie(value: string, secrets: readonly string[]): string {
  const secret = secrets[0];
  if (secret === undefined) {
    throw new Error('cookie signing secret missing');
  }
  return `${value}.${signCookieValue(value, secret)}`;
}
