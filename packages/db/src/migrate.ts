import { fileURLToPath } from 'node:url';

import { drizzle } from 'drizzle-orm/node-postgres';
import { migrate } from 'drizzle-orm/node-postgres/migrator';
import pg from 'pg';

const MIGRATIONS_FOLDER = fileURLToPath(new URL('../drizzle', import.meta.url));

// Arbitrary constant shared by every AuthBase migrator.
const MIGRATION_LOCK_KEY = 4_703_116;

/**
 * Applies the pending SQL migrations of `packages/db/drizzle`. Safe to call
 * repeatedly and from several processes at once: an advisory lock serializes
 * concurrent runs, and already applied migrations are skipped.
 */
export async function runMigrations(url: string): Promise<void> {
  const client = new pg.Client({ connectionString: url, application_name: 'authbase-migrate' });
  await client.connect();
  try {
    // Session-level lock, released when the connection closes.
    await client.query('SELECT pg_advisory_lock($1)', [MIGRATION_LOCK_KEY]);
    await migrate(drizzle({ client }), { migrationsFolder: MIGRATIONS_FOLDER });
  } finally {
    await client.end();
  }
}

/**
 * Drops every object of the database, then applies all migrations again.
 * Destroys all data: development and test databases only.
 */
export async function resetDatabase(url: string): Promise<void> {
  const client = new pg.Client({ connectionString: url, application_name: 'authbase-reset' });
  await client.connect();
  try {
    await client.query(
      `DROP SCHEMA IF EXISTS drizzle CASCADE;
       DROP SCHEMA IF EXISTS public CASCADE;
       CREATE SCHEMA public;
       GRANT USAGE ON SCHEMA public TO PUBLIC;`,
    );
  } finally {
    await client.end();
  }
  await runMigrations(url);
}
