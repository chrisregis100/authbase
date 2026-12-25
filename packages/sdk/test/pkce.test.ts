import { createHash } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import {
  computeS256CodeChallenge,
  createPkcePair,
  generateCodeVerifier,
  generateNonce,
  generateState,
  isValidCodeVerifier,
  verifyPkce,
  verifyS256CodeChallenge,
} from '../src/index.js';

const RFC_VERIFIER = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
const RFC_CHALLENGE = 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM';

describe('PKCE S256', () => {
  it('matches the RFC 7636 appendix B vector', () => {
    expect(computeS256CodeChallenge(RFC_VERIFIER)).toBe(RFC_CHALLENGE);
    expect(verifyS256CodeChallenge(RFC_VERIFIER, RFC_CHALLENGE)).toBe(true);
    expect(verifyPkce(RFC_VERIFIER, RFC_CHALLENGE)).toBe(true);
  });

  it('generates a verifier of 256 bits and a matching challenge', () => {
    const pair = createPkcePair();
    expect(isValidCodeVerifier(pair.codeVerifier)).toBe(true);
    expect(pair.codeChallengeMethod).toBe('S256');
    expect(pair.codeChallenge).toBe(
      createHash('sha256').update(pair.codeVerifier, 'ascii').digest('base64url'),
    );
    expect(verifyPkce(pair.codeVerifier, pair.codeChallenge)).toBe(true);
    expect(verifyPkce(generateCodeVerifier(), pair.codeChallenge)).toBe(false);
  });
});

describe('state and nonce', () => {
  it('generates distinct 256-bit base64url values', () => {
    const state = generateState();
    const nonce = generateNonce();
    expect(state).toMatch(/^[A-Za-z0-9_-]+$/);
    expect(nonce).toMatch(/^[A-Za-z0-9_-]+$/);
    expect(Buffer.from(state, 'base64url').byteLength).toBe(32);
    expect(Buffer.from(nonce, 'base64url').byteLength).toBe(32);
    expect(state).not.toBe(nonce);
  });
});
