import { getServerSession } from '@authbase/sdk/next';

import { getAuthRuntime } from '@/lib/auth';
import { requestOrigin } from '@/lib/http';
import { clearSessionLoggedOut } from '@/lib/refresh-session';

export async function GET(request: Request): Promise<Response> {
  const url = new URL(request.url);
  const error = url.searchParams.get('error');
  if (error !== null && error !== '') {
    const home = new URL('/', requestOrigin(request));
    home.searchParams.set('error', error);
    return Response.redirect(home, 302);
  }

  const { env, handlers } = getAuthRuntime();
  const response = await handlers.callback(request);
  if (response.status >= 300 && response.status < 400) {
    const cookieHeader = response.headers
      .getSetCookie()
      .map((cookie) => cookie.split(';', 1)[0] ?? '')
      .filter((cookie) => cookie !== '')
      .join('; ');
    if (cookieHeader !== '') {
      const session = await getServerSession({
        sessionSecret: env.sessionSecret,
        cookiePrefix: env.cookiePrefix,
        request: new Request(request.url, { headers: { cookie: cookieHeader } }),
      });
      if (session !== null) {
        clearSessionLoggedOut(session.user.sid);
      }
    }
  }
  return response;
}
