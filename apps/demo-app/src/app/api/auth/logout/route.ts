import { getServerSession } from '@authbase/sdk/next';

import { getAuthRuntime } from '@/lib/auth';
import { isCrossSiteRequest } from '@/lib/http';
import { markSessionLoggedOut } from '@/lib/refresh-session';

export async function GET(request: Request): Promise<Response> {
  return logout(request);
}

export async function POST(request: Request): Promise<Response> {
  return logout(request);
}

async function logout(request: Request): Promise<Response> {
  const { env, handlers } = getAuthRuntime();
  if (isCrossSiteRequest(request)) {
    return handlers.logout(request);
  }

  const session = await getServerSession({
    sessionSecret: env.sessionSecret,
    cookiePrefix: env.cookiePrefix,
    request,
  });
  const response = await handlers.logout(request);
  if (session !== null && response.status < 400) {
    markSessionLoggedOut(session.user.sid, session.tokens.refreshToken);
  }
  return response;
}
