import { getServerSession } from '@authbase/sdk/next';

import { getAuthRuntime } from '@/lib/auth';
import { isCrossSiteRequest, jsonResponse, redirectResponse, requestOrigin } from '@/lib/http';
import { buildSessionPayload, clearSessionCookies, writeSessionCookies } from '@/lib/rp-session';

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

  try {
    const tokens = await client.refreshTokens(session.tokens.refreshToken);
    await client.verifyAccessToken(tokens.accessToken);
    const user = await client.verifyIdToken(tokens.idToken);
    const payload = buildSessionPayload(tokens, user, Math.floor(Date.now() / 1000));
    const cookies = writeSessionCookies({
      requestUrl: request.url,
      cookiePrefix: env.cookiePrefix,
      sessionSecret: env.sessionSecret,
      payload,
      cookieHeader: request.headers.get('cookie'),
    });
    const accept = request.headers.get('accept') ?? '';
    if (accept.includes('text/html')) {
      return redirectResponse(new URL('/dashboard', requestOrigin(request)).toString(), cookies);
    }
    return jsonResponse(
      200,
      {
        user: payload.user,
        expiresAt: payload.tokens.expiresAt,
      },
      cookies,
    );
  } catch {
    const cookies = clearSessionCookies({
      requestUrl: request.url,
      cookiePrefix: env.cookiePrefix,
      cookieHeader: request.headers.get('cookie'),
    });
    const accept = request.headers.get('accept') ?? '';
    if (accept.includes('text/html')) {
      const home = new URL('/', requestOrigin(request));
      home.searchParams.set('error', 'invalid_grant');
      return redirectResponse(home.toString(), cookies);
    }
    return jsonResponse(401, { error: 'invalid_grant' }, cookies);
  }
}
