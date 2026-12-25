const INTERACTION_RESUME = /^\/oauth\/authorize\/[A-Za-z0-9_-]+$/;

/** Resume path returned by interaction login/abort. Rejects open redirects. */
export function isSafeInteractionResume(redirectTo: string): boolean {
  return INTERACTION_RESUME.test(redirectTo);
}

export function interactionQuery(uid: string | undefined): string {
  if (uid === undefined || uid.length === 0) {
    return '';
  }
  return `?interaction=${encodeURIComponent(uid)}`;
}

const SAFE_RETURN_PATH = /^\/(?:account|admin|consent)(?:\/[A-Za-z0-9._~!$&'()*+,;=:@/-]*)?$/;

/** Same-origin portal path after login. Rejects open redirects and protocol-relative URLs. */
export function safeReturnTo(value: string | undefined): string | undefined {
  if (value === undefined || value.length === 0) {
    return undefined;
  }
  if (!value.startsWith('/') || value.startsWith('//') || value.includes('\\')) {
    return undefined;
  }
  if (value.includes('://') || value.includes('\n') || value.includes('\r')) {
    return undefined;
  }
  const path = value.split('?')[0] ?? '';
  if (!SAFE_RETURN_PATH.test(path)) {
    return undefined;
  }
  return value;
}

export function loginHref(returnTo: string | undefined, interactionUid?: string): string {
  const params = new URLSearchParams();
  if (interactionUid !== undefined && interactionUid.length > 0) {
    params.set('interaction', interactionUid);
  }
  const safe = safeReturnTo(returnTo);
  if (safe !== undefined) {
    params.set('returnTo', safe);
  }
  const query = params.toString();
  return query.length === 0 ? '/login' : `/login?${query}`;
}
