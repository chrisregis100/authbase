import { NextResponse } from 'next/server';
import type { NextRequest } from 'next/server';

import { applySecurityHeaders, contentSecurityPolicy } from '@/lib/security-headers';

export function proxy(request: NextRequest): NextResponse {
  const nonce = Buffer.from(crypto.randomUUID()).toString('base64');
  const requestHeaders = new Headers(request.headers);
  requestHeaders.set('x-nonce', nonce);

  const isDev = process.env.NODE_ENV !== 'production';
  const forwardedProto = request.headers.get('x-forwarded-proto');
  const isHttps = forwardedProto === 'https' || request.nextUrl.protocol === 'https:';
  const headerInput = {
    nonce,
    isDev,
    isHttps,
    isProduction: process.env.NODE_ENV === 'production',
  };

  requestHeaders.set('Content-Security-Policy', contentSecurityPolicy(headerInput));

  const response = NextResponse.next({
    request: { headers: requestHeaders },
  });
  applySecurityHeaders(response.headers, headerInput);
  return response;
}

export const config = {
  matcher: ['/((?!_next/static|_next/image|favicon.ico).*)'],
};
