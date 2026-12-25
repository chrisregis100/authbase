import { z } from 'zod';

export const URI_MAX_LENGTH = 2048;
export const HTTPS_URL_MAX_LENGTH = 512;

export const REDIRECT_URI_VIOLATIONS = [
  'too_long',
  'wildcard',
  'fragment',
  'malformed',
  'not_absolute',
  'forbidden_scheme',
  'insecure_scheme',
  'credentials',
] as const;
export type RedirectUriViolation = (typeof REDIRECT_URI_VIOLATIONS)[number];

export interface RedirectUriOptions {
  /**
   * Accepts `http://localhost` and `http://127.0.0.1`. `SEC-08` allows it outside production
   * only, so it defaults to `false`.
   */
  allowInsecureLoopback?: boolean;
}

const INSECURE_LOOPBACK_HOSTS: ReadonlySet<string> = new Set(['localhost', '127.0.0.1']);
const SCHEME = /^([A-Za-z][A-Za-z0-9+.-]*):/;
// Whitespace, C0 controls, DEL and backslash: the WHATWG URL parser strips or rewrites them, which
// would make the parsed URI differ from the string that is stored and compared.
// eslint-disable-next-line no-control-regex
const REWRITTEN_BY_URL_PARSER = /[\s\u0000-\u001f\u007f\\]/;

function parseUrl(value: string): URL | null {
  try {
    return new URL(value);
  } catch {
    return null;
  }
}

/**
 * Applies `SEC-08` to a redirect URI (`redirect_uri`, `post_logout_redirect_uri`,
 * `backchannel_logout_uri`) and returns the first violation, or `null` when the URI is acceptable.
 */
export function findRedirectUriViolation(
  uri: string,
  options: RedirectUriOptions = {},
): RedirectUriViolation | null {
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

export function isValidRedirectUri(uri: string, options: RedirectUriOptions = {}): boolean {
  return findRedirectUriViolation(uri, options) === null;
}

/**
 * Exact, character-by-character comparison against the registered whitelist (`SEC-08`). Neither
 * side is normalized: case, port, trailing slash and query string must all be identical.
 */
export function isRegisteredRedirectUri(registered: readonly string[], candidate: string): boolean {
  return registered.includes(candidate);
}

const REDIRECT_URI_VIOLATION_MESSAGES: Record<RedirectUriViolation, string> = {
  too_long: `L'URI dépasse ${URI_MAX_LENGTH} caractères.`,
  wildcard: "L'URI ne doit contenir aucun caractère générique (*).",
  fragment: "L'URI ne doit pas contenir de fragment (#).",
  malformed: "L'URI est mal formée.",
  not_absolute: "L'URI doit être absolue.",
  forbidden_scheme: 'Seul le schéma https:// est autorisé.',
  insecure_scheme: 'Le schéma http:// est réservé à localhost et 127.0.0.1 hors production.',
  credentials: "L'URI ne doit pas contenir d'identifiants.",
};

/** Marker carried by the Zod issues that map to the `INVALID_REDIRECT_URI` error code. */
export const INVALID_REDIRECT_URI_ISSUE = 'INVALID_REDIRECT_URI';

/**
 * Redirect URI accepted in a request body. It enforces every environment-independent rule of
 * `SEC-08` and tolerates the `http://` loopback forms: a production server must additionally call
 * `findRedirectUriViolation(uri)` with its default options.
 */
export const RedirectUriSchema = z
  .string()
  .check((ctx) => {
    const violation = findRedirectUriViolation(ctx.value, { allowInsecureLoopback: true });
    if (violation !== null) {
      ctx.issues.push({
        code: 'custom',
        input: ctx.value,
        message: REDIRECT_URI_VIOLATION_MESSAGES[violation],
        params: { apiErrorCode: INVALID_REDIRECT_URI_ISSUE, violation },
      });
    }
  })
  .meta({ format: 'uri', maxLength: URI_MAX_LENGTH });

export function isHttpsUrl(value: string): boolean {
  if (!value.startsWith('https://') || REWRITTEN_BY_URL_PARSER.test(value)) {
    return false;
  }
  const url = parseUrl(value);
  return url !== null && url.hostname !== '' && url.username === '' && url.password === '';
}

/** `https:` URL of at most 512 characters, used for `avatarUrl` and `logoUrl`. */
export const HttpsUrlSchema = z
  .string()
  .max(HTTPS_URL_MAX_LENGTH)
  .check((ctx) => {
    if (!isHttpsUrl(ctx.value)) {
      ctx.issues.push({
        code: 'custom',
        input: ctx.value,
        message: "L'URL doit être absolue et utiliser le schéma https://.",
      });
    }
  })
  .meta({ format: 'uri' });
