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
