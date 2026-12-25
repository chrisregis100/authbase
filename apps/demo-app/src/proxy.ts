import { withAuthBaseMiddleware } from '@authbase/sdk/next';
import { NextResponse } from 'next/server';
import type { NextRequest } from 'next/server';

import { loadEnv } from '@/config/env';

export async function proxy(request: NextRequest): Promise<Response> {
  const env = loadEnv();
  const redirect = await withAuthBaseMiddleware(request, {
    sessionSecret: env.sessionSecret,
    cookiePrefix: env.cookiePrefix,
    loginPath: '/api/auth/login',
    protectedPaths: ['/dashboard'],
  });
  if (redirect !== null) {
    return redirect;
  }
  return NextResponse.next();
}

export const config = {
  matcher: ['/dashboard', '/dashboard/:path*'],
};
