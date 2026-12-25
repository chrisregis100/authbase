import { cookieBaseName, shouldUseSecureCookies } from './cookies.js';
import { readSessionFromCookies } from './session.js';

export interface AuthBaseMiddlewareOptions {
  sessionSecret: string;
  cookiePrefix?: string;
  loginPath?: string;
  protectedPaths?: string[];
}

function isAuthRoute(pathname: string, loginPath: string): boolean {
  return pathname === loginPath || pathname.startsWith('/api/auth/') || pathname === '/api/auth';
}

function isProtectedPath(pathname: string, protectedPaths: readonly string[] | undefined): boolean {
  if (protectedPaths === undefined || protectedPaths.length === 0) {
    return false;
  }
  return protectedPaths.some(
    (path) => pathname === path || pathname.startsWith(path.endsWith('/') ? path : `${path}/`),
  );
}

/**
 * Protects application routes. Returns a redirect `Response` when the encrypted session cookie is
 * missing or invalid; otherwise returns `null` so the caller can continue.
 */
export async function withAuthBaseMiddleware(
  request: Request,
  options: AuthBaseMiddlewareOptions,
): Promise<Response | null> {
  const url = new URL(request.url);
  const loginPath = options.loginPath ?? '/api/auth/login';
  if (
    isAuthRoute(url.pathname, loginPath) ||
    !isProtectedPath(url.pathname, options.protectedPaths)
  ) {
    return null;
  }
  const session = await readSessionFromCookies({
    sessionSecret: options.sessionSecret,
    request,
    ...(options.cookiePrefix === undefined ? {} : { cookiePrefix: options.cookiePrefix }),
    secureCookies: shouldUseSecureCookies(request.url),
  });
  if (session !== null) {
    return null;
  }
  const loginUrl = new URL(loginPath, url.origin);
  loginUrl.searchParams.set('returnTo', `${url.pathname}${url.search}`);
  return Response.redirect(loginUrl, 302);
}

export function sessionCookieName(cookiePrefix: string | undefined, requestUrl: string): string {
  return cookieBaseName(
    cookiePrefix ?? 'authbase_rp_',
    'session',
    shouldUseSecureCookies(requestUrl),
  );
}
