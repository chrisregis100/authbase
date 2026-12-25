import { describe, expect, it } from 'vitest';

import * as api from './index.js';

describe('@authbase/db public API', () => {
  // audit_logs is append-only: a helper that updates or deletes its rows must
  // not be added here, and any new function has to be listed consciously.
  it('exports only functions that open a connection, migrate or create identifiers', () => {
    const functions = Object.entries(api)
      .filter(([, value]) => typeof value === 'function')
      .map(([name]) => name);

    expect(functions.toSorted()).toEqual(['createDatabase', 'newId', 'runMigrations']);
  });

  it('exports the 10 tables of specification section 5.2', () => {
    const tables = Object.entries(api)
      .filter(([, value]) => typeof value === 'object' && !Array.isArray(value))
      .map(([name]) => name);

    expect(tables.toSorted()).toEqual([
      'auditLogs',
      'authorizationCodes',
      'consents',
      'mfaFactors',
      'oauthClients',
      'refreshTokens',
      'sessions',
      'signingKeys',
      'users',
      'verificationTokens',
    ]);
  });
});
