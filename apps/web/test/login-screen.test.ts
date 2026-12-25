import { describe, expect, it } from 'vitest';

import { initialLoginScreen } from '../src/lib/login-screen.js';

describe('initial login screen', () => {
  it('opens the standalone form when no interaction is present', () => {
    expect(initialLoginScreen(undefined)).toBe('form');
  });

  it('opens the interrupted screen for an invalid interaction uid', () => {
    expect(initialLoginScreen('not a uid')).toBe('interrupted');
    expect(initialLoginScreen('')).toBe('interrupted');
  });

  it('loads a well-formed interaction uid', () => {
    expect(initialLoginScreen('abc_DEF-123')).toBe('loading');
  });
});
