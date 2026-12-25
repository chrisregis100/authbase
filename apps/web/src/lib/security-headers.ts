export interface SecurityHeaderInput {
  readonly nonce: string;
  readonly isDev: boolean;
  readonly isHttps: boolean;
  readonly isProduction: boolean;
}

export function contentSecurityPolicy(input: SecurityHeaderInput): string {
  const scriptSrc = input.isDev
    ? `'self' 'nonce-${input.nonce}' 'unsafe-eval'`
    : `'self' 'nonce-${input.nonce}'`;
  return [
    "default-src 'self'",
    `script-src ${scriptSrc}`,
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' https: data:",
    "connect-src 'self'",
    "frame-ancestors 'none'",
    "base-uri 'self'",
    "form-action 'self'",
  ].join('; ');
}

export function applySecurityHeaders(headers: Headers, input: SecurityHeaderInput): void {
  headers.set('X-Content-Type-Options', 'nosniff');
  headers.set('X-Frame-Options', 'DENY');
  headers.set('Referrer-Policy', 'no-referrer');
  headers.set('Cache-Control', 'no-store, no-cache, must-revalidate');
  headers.set('Content-Security-Policy', contentSecurityPolicy(input));
  if (input.isProduction && input.isHttps) {
    headers.set('Strict-Transport-Security', 'max-age=63072000; includeSubDomains; preload');
  }
}
