import { getServerSession } from '@authbase/sdk/next';

import { getAuthRuntime } from '@/lib/auth';
import { markSessionLoggedOut } from '@/lib/refresh-session';

export async function GET(request: Request): Promise<Response> {
  return logout(request);
}

export async function POST(request: Request): Promise<Response> {
  return logout(request);
}

async function logout(request: Request): Promise<Response> {
  const { env, handlers } = getAuthRuntime();
  const session = await getServerSession({
    sessionSecret: env.sessionSecret,
    cookiePrefix: env.cookiePrefix,
    request,
  });
  if (session !== null) {
    markSessionLoggedOut(session.user.sid);
  }
  return handlers.logout(request);
}
