import { getServerSession } from '@authbase/sdk/next';

import { getAuthRuntime } from '@/lib/auth';
import { isCrossSiteRequest, jsonResponse, redirectResponse, requestOrigin } from '@/lib/http';
import {
  isRefreshTokenLoggedOut,
  isSessionLoggedOut,
  refreshDemoSession,
} from '@/lib/refresh-session';
import { clearSessionCookies, writeSessionCookies } from '@/lib/rp-session';

export async function POST(request: Request): Promise<Response> {
  const wantsHtml = (request.headers.get('accept') ?? '').includes('text/html');
  const origin = requestOrigin(request);

  if (isCrossSiteRequest(request)) {
    return refreshErrorResponse(wantsHtml, origin, 403, 'cross_site_refresh');
  }

  const { client, env } = getAuthRuntime();
  const session = await getServerSession({
    sessionSecret: env.sessionSecret,
    cookiePrefix: env.cookiePrefix,
    request,
  });
  if (session === null) {
    if (wantsHtml) {
      return redirectResponse(new URL('/api/auth/login?returnTo=/dashboard', origin).toString());
    }
    return jsonResponse(401, { error: 'unauthenticated' });
  }
  if (
    session.tokens.refreshToken === undefined ||
    isRefreshTokenLoggedOut(session.tokens.refreshToken) ||
    isSessionLoggedOut(session.user.sid)
  ) {
    const cookies = clearSessionCookies({
      requestUrl: request.url,
      cookiePrefix: env.cookiePrefix,
      cookieHeader: request.headers.get('cookie'),
    });
    if (wantsHtml) {
      const home = new URL('/', origin);
      home.searchParams.set('error', 'invalid_grant');
      return redirectResponse(home.toString(), cookies);
    }
    return jsonResponse(
      session.tokens.refreshToken === undefined ? 400 : 401,
      {
        error:
          session.tokens.refreshToken === undefined ? 'refresh_token_missing' : 'invalid_grant',
      },
      cookies,
    );
  }

  const outcome = await refreshDemoSession({
    client,
    refreshToken: session.tokens.refreshToken,
    user: session.user,
  });

  if (
    outcome.kind === 'ok' &&
    !isSessionLoggedOut(session.user.sid) &&
    !isRefreshTokenLoggedOut(session.tokens.refreshToken)
  ) {
    const cookies = writeSessionCookies({
      requestUrl: request.url,
      cookiePrefix: env.cookiePrefix,
      sessionSecret: env.sessionSecret,
      payload: outcome.payload,
      cookieHeader: request.headers.get('cookie'),
    });
    if (wantsHtml) {
      return redirectResponse(new URL('/dashboard', origin).toString(), cookies);
    }
    return jsonResponse(
      200,
      {
        user: outcome.payload.user,
        expiresAt: outcome.payload.tokens.expiresAt,
      },
      cookies,
    );
  }

  if (outcome.kind === 'transient') {
    if (wantsHtml) {
      const dashboard = new URL('/dashboard', origin);
      dashboard.searchParams.set('error', 'refresh_unavailable');
      return redirectResponse(dashboard.toString());
    }
    return jsonResponse(503, { error: 'refresh_unavailable' });
  }

  const cookies = clearSessionCookies({
    requestUrl: request.url,
    cookiePrefix: env.cookiePrefix,
    cookieHeader: request.headers.get('cookie'),
  });
  if (wantsHtml) {
    const home = new URL('/', origin);
    home.searchParams.set('error', 'invalid_grant');
    return redirectResponse(home.toString(), cookies);
  }
  return jsonResponse(401, { error: 'invalid_grant' }, cookies);
}

function refreshErrorResponse(
  wantsHtml: boolean,
  origin: string,
  status: number,
  error: string,
): Response {
  if (wantsHtml) {
    const home = new URL('/', origin);
    home.searchParams.set('error', error);
    return redirectResponse(home.toString());
  }
  return jsonResponse(status, { error });
}
