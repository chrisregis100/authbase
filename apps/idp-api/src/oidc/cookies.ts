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
 * Reads a Keygrip short cookie as issued by `oidc-provider` / the `cookies`
 * package: `name=value` plus `name.sig=HMAC-SHA1(name=value)`.
 */
export function readKeygripCookie(
  header: string | undefined,
  name: string,
  secrets: readonly string[],
): string | undefined {
  const values = cookieOccurrences(header, name);
  const signatures = cookieOccurrences(header, `${name}.sig`);
  if (values.length !== 1 || signatures.length !== 1) {
    return undefined;
  }
  const value = values[0] ?? '';
  const signature = signatures[0] ?? '';
  if (value.length === 0 || signature.length === 0) {
    return undefined;
  }
  for (const secret of secrets) {
    if (constantTimeEqual(signature, signKeygripCookie(name, value, secret))) {
      return value;
    }
  }
  return undefined;
}

export function signKeygripCookie(name: string, value: string, secret: string): string {
  return createHmac('sha1', secret)
    .update(`${name}=${value}`)
    .digest('base64')
    .replaceAll('/', '_')
    .replaceAll('+', '-')
    .replaceAll('=', '');
}

export function keygripCookieHeader(
  name: string,
  value: string,
  secrets: readonly string[],
): string {
  const secret = secrets[0];
  if (secret === undefined) {
    throw new Error('cookie signing secret missing');
  }
  return `${name}=${value}; ${name}.sig=${signKeygripCookie(name, value, secret)}`;
}
