import { COOKIE_NAMES } from '@authbase/contracts';

/** Reads the readable CSRF cookie (`SEC-06`). Tries the `__Host-` name, then the HTTP fallback. */
export function readCsrfCookie(cookieHeader: string): string | undefined {
  const cookies = parseCookieHeader(cookieHeader);
  return cookies.get(COOKIE_NAMES.secure.csrf) ?? cookies.get(COOKIE_NAMES.insecure.csrf);
}

export function parseCookieHeader(cookieHeader: string): Map<string, string> {
  const cookies = new Map<string, string>();
  if (cookieHeader.trim().length === 0) {
    return cookies;
  }
  for (const part of cookieHeader.split(';')) {
    const separator = part.indexOf('=');
    if (separator <= 0) {
      continue;
    }
    const name = part.slice(0, separator).trim();
    const value = part.slice(separator + 1).trim();
    if (name.length === 0 || cookies.has(name)) {
      continue;
    }
    cookies.set(name, decodeCookieValue(value));
  }
  return cookies;
}

function decodeCookieValue(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}
