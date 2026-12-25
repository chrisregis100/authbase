import { describe, expect, it } from 'vitest';

import { keygripCookieHeader } from '../src/oidc/cookies.js';
import { matchInteractionCookie } from '../src/services/interaction-cookie.js';
import { TEST_COOKIE_SECRET } from './helpers.js';

const SECRETS = [TEST_COOKIE_SECRET];
const INTERACTION = '__Host-authbase_interaction';

describe('interaction cookie concordance', () => {
  it('accepts a signed cookie whose uid matches the path', () => {
    const uid = 'interactionUidValue01';
    const cookie = keygripCookieHeader(INTERACTION, uid, SECRETS);
    expect(
      matchInteractionCookie({
        uid,
        cookieHeader: cookie,
        cookieSecure: true,
        cookieSigningSecrets: SECRETS,
      }),
    ).toEqual({ kind: 'match', uid });
  });

  it('rejects a missing cookie before any credential check', () => {
    expect(
      matchInteractionCookie({
        uid: 'interactionUidValue01',
        cookieHeader: undefined,
        cookieSecure: true,
        cookieSigningSecrets: SECRETS,
      }),
    ).toEqual({ kind: 'missing' });
  });

  it('rejects a cookie that belongs to another interaction', () => {
    const cookie = keygripCookieHeader(INTERACTION, 'otherInteractionUid', SECRETS);
    expect(
      matchInteractionCookie({
        uid: 'interactionUidValue01',
        cookieHeader: cookie,
        cookieSecure: true,
        cookieSigningSecrets: SECRETS,
      }),
    ).toEqual({ kind: 'mismatch' });
  });
});
