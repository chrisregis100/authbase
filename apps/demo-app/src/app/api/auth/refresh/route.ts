import { getServerSession } from '@authbase/sdk/next';

import { getAuthRuntime } from '@/lib/auth';
import { isCrossSiteRequest, jsonResponse, redirectResponse, requestOrigin } from '@/lib/http';
import { refreshDemoSession } from '@/lib/refresh-session';
import { clearSessionCookies, writeSessionCookies } from '@/lib/rp-session';

export async function POST(request: Request): Promise<Response> {
  if (isCrossSiteRequest(request)) {
    return jsonResponse(403, { error: 'cross_site_refresh' });
  }

  const { client, env } = getAuthRuntime();
  const session = await getServerSession({
    sessionSecret: env.sessionSecret,
    cookiePrefix: env.cookiePrefix,
    request,
  });
  if (session === null) {
    return jsonResponse(401, { error: 'unauthenticated' });
  }
  if (session.tokens.refreshToken === undefined) {
    return jsonResponse(400, { error: 'refresh_token_missing' });
  }

  const outcome = await refreshDemoSession({
    client,
    refreshToken: session.tokens.refreshToken,
    user: session.user,
  });
  const accept = request.headers.get('accept') ?? '';
  const wantsHtml = accept.includes('text/html');

  if (outcome.kind === 'ok') {
    const cookies = writeSessionCookies({
      requestUrl: request.url,
      cookiePrefix: env.cookiePrefix,
      sessionSecret: env.sessionSecret,
      payload: outcome.payload,
      cookieHeader: request.headers.get('cookie'),
    });
    if (wantsHtml) {
      return redirectResponse(new URL('/dashboard', requestOrigin(request)).toString(), cookies);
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
      const dashboard = new URL('/dashboard', requestOrigin(request));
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
    const home = new URL('/', requestOrigin(request));
    home.searchParams.set('error', 'invalid_grant');
    return redirectResponse(home.toString(), cookies);
  }
  return jsonResponse(401, { error: 'invalid_grant' }, cookies);
}
