export function isCrossSiteRequest(request: Request): boolean {
  const fetchSite = request.headers.get('sec-fetch-site');
  if (fetchSite === 'cross-site' || fetchSite === 'same-site') {
    return true;
  }
  const origin = request.headers.get('origin');
  // Chromium sends `Origin: null` on form POST when Referrer-Policy is no-referrer.
  if (origin === null || origin === '' || origin === 'null') {
    return false;
  }
  try {
    return new URL(origin).origin !== requestOrigin(request);
  } catch {
    return true;
  }
}

export function requestOrigin(request: Request): string {
  const url = new URL(request.url);
  const host = request.headers.get('host');
  if (host !== null && host !== '') {
    return `${url.protocol}//${host}`;
  }
  return url.origin;
}

export function jsonResponse(
  status: number,
  body: unknown,
  cookies: readonly string[] = [],
): Response {
  const headers = new Headers({
    'Content-Type': 'application/json',
    'Cache-Control': 'no-store',
  });
  for (const cookie of cookies) {
    headers.append('Set-Cookie', cookie);
  }
  return new Response(JSON.stringify(body), { status, headers });
}

export function redirectResponse(location: string, cookies: readonly string[] = []): Response {
  const headers = new Headers({
    Location: location,
    'Cache-Control': 'no-store',
    'Referrer-Policy': 'no-referrer',
  });
  for (const cookie of cookies) {
    headers.append('Set-Cookie', cookie);
  }
  return new Response(null, { status: 303, headers });
}
