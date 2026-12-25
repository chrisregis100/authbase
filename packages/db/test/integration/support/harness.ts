import { sql } from 'drizzle-orm';
import { afterAll, beforeEach, expect, inject } from 'vitest';

import { createDatabase } from '../../../src/index.js';
import type { Database } from '../../../src/index.js';

const SQLSTATE = {
  notNull: '23502',
  foreignKey: '23503',
  unique: '23505',
  check: '23514',
  featureNotSupported: '0A000',
  insufficientPrivilege: '42501',
} as const;

export type ViolationKind = keyof typeof SQLSTATE;

/**
 * Connects the current test file to the migrated test database and empties
 * every table before each test.
 */
export function useDatabase(): Database {
  const connection = createDatabase(inject('databaseUrl'), { maxConnections: 2 });

  beforeEach(async () => {
    await connection.db.execute(sql`
      TRUNCATE users, sessions, verification_tokens, oauth_clients, authorization_codes,
        refresh_tokens, consents, signing_keys, audit_logs, mfa_factors
    `);
  });

  afterAll(async () => {
    await connection.close();
  });

  return connection.db;
}

interface PostgresError {
  code: string;
  constraint?: string;
}

function isPostgresError(value: unknown): value is PostgresError {
  return (
    typeof value === 'object' &&
    value !== null &&
    'code' in value &&
    typeof value.code === 'string' &&
    'severity' in value
  );
}

// Drizzle wraps the driver error: the PostgreSQL error is somewhere in the cause chain.
function findPostgresError(error: unknown): PostgresError | undefined {
  let current = error;
  while (current !== undefined && current !== null) {
    if (isPostgresError(current)) {
      return current;
    }
    current = current instanceof Error ? current.cause : undefined;
  }
  return undefined;
}

async function rejectionOf(operation: PromiseLike<unknown>): Promise<unknown> {
  try {
    await operation;
  } catch (error) {
    return error;
  }
  return undefined;
}

/** Asserts that PostgreSQL rejects the statement with the given error class and constraint. */
export async function expectViolation(
  operation: PromiseLike<unknown>,
  kind: ViolationKind,
  constraint?: string,
): Promise<void> {
  const error = await rejectionOf(operation);
  expect(error, 'the statement was accepted by PostgreSQL').toBeDefined();

  const postgresError = findPostgresError(error);
  expect(postgresError, `not a PostgreSQL error: ${String(error)}`).toBeDefined();
  expect(postgresError?.code).toBe(SQLSTATE[kind]);
  if (constraint !== undefined) {
    expect(postgresError?.constraint).toBe(constraint);
  }
}
