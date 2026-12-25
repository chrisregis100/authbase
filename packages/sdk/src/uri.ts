import { AuthBaseError } from './errors.js';

const URI_MAX_LENGTH = 2048;
const INSECURE_LOOPBACK_HOSTS: ReadonlySet<string> = new Set(['localhost', '127.0.0.1']);
const SCHEME = /^([A-Za-z][A-Za-z0-9+.-]*):/;
// eslint-disable-next-line no-control-regex
const REWRITTEN_BY_URL_PARSER = /[\s\u0000-\u001f\u007f\\]/;

export interface RedirectUriOptions {
  allowInsecureLoopback?: boolean;
}

function parseUrl(value: string): URL | null {
  try {
    return new URL(value);
  } catch {
    return null;
  }
}

/**
 * `SEC-08` / A29: web redirect URIs only. `https://` in production; `http://localhost` and
 * `http://127.0.0.1` only when `allowInsecureLoopback` is true. Private schemes are refused.
 */
export function findRedirectUriViolation(
  uri: string,
  options: RedirectUriOptions = {},
): string | null {
  if (uri.length > URI_MAX_LENGTH) {
    return 'too_long';
  }
  if (uri.includes('*')) {
    return 'wildcard';
  }
  if (uri.includes('#')) {
    return 'fragment';
  }
  if (REWRITTEN_BY_URL_PARSER.test(uri)) {
    return 'malformed';
  }
  const scheme = SCHEME.exec(uri)?.[1]?.toLowerCase();
  if (scheme === undefined) {
    return 'not_absolute';
  }
  if (scheme !== 'https' && scheme !== 'http') {
    return 'forbidden_scheme';
  }
  if (!uri.startsWith('://', scheme.length)) {
    return 'malformed';
  }
  const url = parseUrl(uri);
  if (url === null || url.hostname === '') {
    return 'malformed';
  }
  if (url.username !== '' || url.password !== '') {
    return 'credentials';
  }
  if (
    scheme === 'http' &&
    !(options.allowInsecureLoopback === true && INSECURE_LOOPBACK_HOSTS.has(url.hostname))
  ) {
    return 'insecure_scheme';
  }
  return null;
}

export function assertRedirectUri(uri: string, options: RedirectUriOptions, label: string): void {
  const violation = findRedirectUriViolation(uri, options);
  if (violation !== null) {
    throw new AuthBaseError('INVALID_REDIRECT_URI', `${label} is not an allowed web redirect URI`);
  }
}

export function parseIssuer(issuer: string): URL {
  if (issuer.endsWith('/')) {
    throw new AuthBaseError('INVALID_CONFIG', 'issuer must not have a trailing slash');
  }
  const url = parseUrl(issuer);
  if (url === null || url.hostname === '') {
    throw new AuthBaseError('INVALID_CONFIG', 'issuer must be an absolute URL');
  }
  if (url.username !== '' || url.password !== '' || url.search !== '' || url.hash !== '') {
    throw new AuthBaseError('INVALID_CONFIG', 'issuer must not contain credentials, query or hash');
  }
  return url;
}

export function isLoopbackHttpUrl(url: URL): boolean {
  return url.protocol === 'http:' && INSECURE_LOOPBACK_HOSTS.has(url.hostname);
}

/** Endpoint URLs from discovery must share the issuer origin and use https, or loopback http. */
export function assertIssuerEndpoint(
  endpoint: string,
  issuer: URL,
  allowInsecureLoopback: boolean,
  label: string,
): void {
  const url = parseUrl(endpoint);
  if (url === null) {
    throw new AuthBaseError('INVALID_DISCOVERY', `${label} is not an absolute URL`);
  }
  if (url.origin !== issuer.origin) {
    throw new AuthBaseError('INVALID_DISCOVERY', `${label} origin must match the issuer`);
  }
  if (url.protocol === 'https:') {
    return;
  }
  if (allowInsecureLoopback && isLoopbackHttpUrl(url) && isLoopbackHttpUrl(issuer)) {
    return;
  }
  throw new AuthBaseError('INVALID_DISCOVERY', `${label} must use https`);
}

// eslint-disable-next-line no-control-regex
const UNSAFE_RETURN_TO = /[\s\u0000-\u001f\u007f\\]/;

/** Relative in-app path only: starts with `/` and is not a protocol-relative URL. */
export function isSafeReturnTo(value: string): boolean {
  if (typeof value !== 'string' || value === '' || UNSAFE_RETURN_TO.test(value)) {
    return false;
  }
  if (!value.startsWith('/') || value.startsWith('//')) {
    return false;
  }
  try {
    const decoded = decodeURIComponent(value);
    if (
      decoded !== value &&
      (!decoded.startsWith('/') || decoded.startsWith('//') || UNSAFE_RETURN_TO.test(decoded))
    ) {
      return false;
    }
  } catch {
    return false;
  }
  return true;
}
