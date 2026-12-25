import { readFile } from 'node:fs/promises';

import pg from 'pg';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { runMigrations } from '../../src/index.js';
import { resetDatabase } from '../../src/migrate.js';

import { createTestDatabase } from './support/test-database.js';
import type { TestDatabase } from './support/test-database.js';

interface Journal {
  entries: { tag: string }[];
}

async function readJournal(): Promise<Journal> {
  const file = new URL('../../drizzle/meta/_journal.json', import.meta.url);
  return JSON.parse(await readFile(file, 'utf8')) as Journal;
}

async function query<Row extends pg.QueryResultRow>(url: string, text: string): Promise<Row[]> {
  const client = new pg.Client({ connectionString: url });
  await client.connect();
  try {
    return (await client.query<Row>(text)).rows;
  } finally {
    await client.end();
  }
}

async function listTables(url: string): Promise<string[]> {
  const rows = await query<{ tablename: string }>(
    url,
    `SELECT tablename FROM pg_tables WHERE schemaname = 'public' ORDER BY tablename`,
  );
  return rows.map((row) => row.tablename);
}

async function countAppliedMigrations(url: string): Promise<number> {
  const rows = await query<{ count: number }>(
    url,
    'SELECT count(*)::int AS count FROM drizzle.__drizzle_migrations',
  );
  return rows[0]?.count ?? 0;
}

const TABLES = [
  'audit_logs',
  'authorization_codes',
  'consents',
  'mfa_factors',
  'oauth_clients',
  'refresh_tokens',
  'sessions',
  'signing_keys',
  'users',
  'verification_tokens',
];

describe('migrations on an empty database', () => {
  let database: TestDatabase;

  beforeEach(async () => {
    database = await createTestDatabase();
  });

  afterEach(async () => {
    await database.drop();
  });

  it('creates the 10 tables and records every migration of the journal', async () => {
    await expect(listTables(database.url)).resolves.toEqual([]);

    await runMigrations(database.url);

    const journal = await readJournal();
    await expect(listTables(database.url)).resolves.toEqual(TABLES);
    await expect(countAppliedMigrations(database.url)).resolves.toBe(journal.entries.length);
  });

  it('does nothing when every migration is already applied', async () => {
    await runMigrations(database.url);
    const applied = await countAppliedMigrations(database.url);

    await runMigrations(database.url);

    await expect(countAppliedMigrations(database.url)).resolves.toBe(applied);
    await expect(listTables(database.url)).resolves.toEqual(TABLES);
  });

  it('applies each migration once when several processes migrate at the same time', async () => {
    await Promise.all([
      runMigrations(database.url),
      runMigrations(database.url),
      runMigrations(database.url),
    ]);

    const journal = await readJournal();
    await expect(countAppliedMigrations(database.url)).resolves.toBe(journal.entries.length);
  });

  it('reset erases the data and leaves a freshly migrated schema', async () => {
    await runMigrations(database.url);
    await query(
      database.url,
      `INSERT INTO users (id, email, password_hash, name)
       VALUES ('0193e0f0-0000-7000-8000-000000000001', 'reset@example.test', 'placeholder', 'Reset');
       CREATE TABLE leftover (id integer)`,
    );

    await resetDatabase(database.url);

    const journal = await readJournal();
    await expect(listTables(database.url)).resolves.toEqual(TABLES);
    await expect(query(database.url, 'SELECT id FROM users')).resolves.toEqual([]);
    await expect(countAppliedMigrations(database.url)).resolves.toBe(journal.entries.length);
  });
});
