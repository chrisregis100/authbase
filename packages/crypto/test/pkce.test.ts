import { createHash } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import {
  computeS256CodeChallenge,
  isValidCodeVerifier,
  isValidS256CodeChallenge,
  verifyS256CodeChallenge,
} from '../src/index.js';

import { thrownBy, untyped } from './helpers.js';

// RFC 7636, Appendix B.
const RFC_VERIFIER = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
const RFC_CHALLENGE = 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM';

const OTHER_VERIFIER = 'a'.repeat(43);

/** What a request parser or a database row can deliver in place of the string `value`. */
function notStrings(value: string): [string, unknown][] {
  return [
    ['an array holding it', [value]],
    ['an array holding it twice', [value, value]],
    ['a String object', Object(value)],
    ['an object whose toString returns it', { toString: () => value }],
    ['its bytes', Buffer.from(value, 'ascii')],
    ['a number', 5],
    ['a BigInt of 43 digits, all unreserved characters', 10n ** 42n],
    ['true', true],
    ['an object', {}],
    ['undefined', undefined],
    ['null', null],
  ];
}

describe('isValidCodeVerifier', () => {
  it.each([
    ['43 characters', 'a'.repeat(43)],
    ['128 characters', 'a'.repeat(128)],
    ['every unreserved character', `${'Az09-._~'.repeat(5)}abc`],
    ['the RFC 7636 example', RFC_VERIFIER],
  ])('accepts %s', (_label, verifier) => {
    expect(isValidCodeVerifier(verifier)).toBe(true);
  });

  it.each([
    ['an empty string', ''],
    ['42 characters', 'a'.repeat(42)],
    ['129 characters', 'a'.repeat(129)],
    ['a space', `${'a'.repeat(42)} `],
    ['a plus sign', `${'a'.repeat(42)}+`],
    ['a slash', `${'a'.repeat(42)}/`],
    ['base64 padding', `${'a'.repeat(42)}=`],
    ['a non-ASCII letter', `${'a'.repeat(42)}\u00e9`],
    ['a trailing newline', `${'a'.repeat(43)}\n`],
    ['a NUL byte', `${'a'.repeat(42)}\u0000`],
  ])('rejects %s', (_label, verifier) => {
    expect(isValidCodeVerifier(verifier)).toBe(false);
  });
});

describe('isValidS256CodeChallenge', () => {
  it('accepts the base64url encoding of a SHA-256 digest', () => {
    expect(isValidS256CodeChallenge(RFC_CHALLENGE)).toBe(true);
  });

  it.each([
    ['an empty string', ''],
    ['42 characters', RFC_CHALLENGE.slice(0, 42)],
    ['44 characters', `${RFC_CHALLENGE}A`],
    ['base64 padding', `${RFC_CHALLENGE}=`],
    ['standard base64', RFC_CHALLENGE.replace('-', '+')],
    ['non-canonical trailing bits', `${RFC_CHALLENGE.slice(0, 42)}N`],
    ['a hex digest', 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'],
  ])('rejects %s', (_label, challenge) => {
    expect(isValidS256CodeChallenge(challenge)).toBe(false);
  });
});

describe('computeS256CodeChallenge', () => {
  it('matches the RFC 7636 Appendix B test vector', () => {
    expect(computeS256CodeChallenge(RFC_VERIFIER)).toBe(RFC_CHALLENGE);
  });

  it('throws on a malformed verifier without quoting it', () => {
    const verifier = 'too-short-verifier';
    const error = thrownBy(() => computeS256CodeChallenge(verifier));

    expect(error).toMatchObject({ name: 'CryptoError', code: 'INVALID_CODE_VERIFIER' });
    expect((error as Error).message).not.toContain(verifier);
  });
});

describe('verifyS256CodeChallenge', () => {
  it('accepts the verifier of the challenge', () => {
    expect(verifyS256CodeChallenge(RFC_VERIFIER, RFC_CHALLENGE)).toBe(true);
    expect(verifyS256CodeChallenge(OTHER_VERIFIER, computeS256CodeChallenge(OTHER_VERIFIER))).toBe(
      true,
    );
  });

  it('rejects a verifier that does not match', () => {
    expect(verifyS256CodeChallenge(OTHER_VERIFIER, RFC_CHALLENGE)).toBe(false);
    expect(verifyS256CodeChallenge(`${RFC_VERIFIER}A`, RFC_CHALLENGE)).toBe(false);
    expect(verifyS256CodeChallenge(RFC_VERIFIER.toLowerCase(), RFC_CHALLENGE)).toBe(false);
  });

  it.each([
    ['empty', ''],
    ['too short', 'a'.repeat(42)],
    ['too long', 'a'.repeat(129)],
    ['outside the unreserved characters', `${'a'.repeat(42)}=`],
  ])(
    'rejects a verifier that is %s, even when its SHA-256 is the challenge',
    (_label, verifier) => {
      const challenge = createHash('sha256').update(verifier, 'utf8').digest('base64url');

      expect(verifyS256CodeChallenge(verifier, challenge)).toBe(false);
      expect(verifyS256CodeChallenge(verifier, RFC_CHALLENGE)).toBe(false);
    },
  );

  it('rejects a malformed challenge', () => {
    expect(verifyS256CodeChallenge(RFC_VERIFIER, '')).toBe(false);
    expect(verifyS256CodeChallenge(RFC_VERIFIER, `${RFC_CHALLENGE}=`)).toBe(false);
    expect(verifyS256CodeChallenge(RFC_VERIFIER, RFC_CHALLENGE.slice(0, 42))).toBe(false);
  });

  it('does not behave like the plain method', () => {
    expect(verifyS256CodeChallenge(RFC_VERIFIER, RFC_VERIFIER)).toBe(false);
    expect(verifyS256CodeChallenge(RFC_CHALLENGE, RFC_CHALLENGE)).toBe(false);
  });
});

describe('a PKCE value that is not a string', () => {
  it.each(notStrings(RFC_VERIFIER))('is not a code_verifier: %s', (_label, value) => {
    const verifier: string = untyped(value);

    expect(isValidCodeVerifier(verifier)).toBe(false);
    expect(verifyS256CodeChallenge(verifier, RFC_CHALLENGE)).toBe(false);
    expect(thrownBy(() => computeS256CodeChallenge(verifier))).toMatchObject({
      name: 'CryptoError',
      code: 'INVALID_CODE_VERIFIER',
    });
  });

  it.each(notStrings(RFC_CHALLENGE))('is not a code_challenge: %s', (_label, value) => {
    const challenge: string = untyped(value);

    expect(isValidS256CodeChallenge(challenge)).toBe(false);
    expect(verifyS256CodeChallenge(RFC_VERIFIER, challenge)).toBe(false);
  });

  it('is refused on both sides at once', () => {
    expect(verifyS256CodeChallenge(untyped([RFC_VERIFIER]), untyped([RFC_CHALLENGE]))).toBe(false);
    expect(verifyS256CodeChallenge(untyped(undefined), untyped(undefined))).toBe(false);
  });
});
