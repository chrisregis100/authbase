import { cookieOccurrences, oidcCookieNames, readKeygripCookie } from '../oidc/cookies.js';

export type InteractionCookieMatch =
  | { readonly kind: 'match'; readonly uid: string }
  | { readonly kind: 'missing' }
  | { readonly kind: 'mismatch' };

/**
 * Spec 3.4 / E4: the interaction cookie must equal the path `:uid` before any
 * credential check. A replaced cookie is treated as a missing interaction.
 */
export function matchInteractionCookie(input: {
  readonly uid: string;
  readonly cookieHeader: string | undefined;
  readonly cookieSecure: boolean;
  readonly cookieSigningSecrets: readonly string[];
}): InteractionCookieMatch {
  if (input.uid.length === 0) {
    return { kind: 'missing' };
  }
  const names = oidcCookieNames(input.cookieSecure);
  const values = cookieOccurrences(input.cookieHeader, names.interaction);
  if (values.length === 0) {
    return { kind: 'missing' };
  }
  const cookieUid = readKeygripCookie(
    input.cookieHeader,
    names.interaction,
    input.cookieSigningSecrets,
  );
  if (cookieUid === undefined || cookieUid !== input.uid) {
    return { kind: 'mismatch' };
  }
  return { kind: 'match', uid: cookieUid };
}
