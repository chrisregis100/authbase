import { fileURLToPath } from 'node:url';

import { drizzle } from 'drizzle-orm/node-postgres';
import { migrate } from 'drizzle-orm/node-postgres/migrator';
import pg from 'pg';

const MIGRATIONS_FOLDER = fileURLToPath(new URL('../drizzle', import.meta.url));

// Arbitrary constant shared by every AuthBase migrator.
const MIGRATION_LOCK_KEY = 4_703_116;

async function migrateLocked(client: pg.Client): Promise<void> {
  await migrate(drizzle({ client }), { migrationsFolder: MIGRATIONS_FOLDER });
}

/**
 * Connects `client`, runs `operation` while holding the migration lock, then
 * closes the client. The lock is session-level: closing releases it.
 */
async function withMigrationLock(
  client: pg.Client,
  operation: (client: pg.Client) => Promise<void>,
): Promise<void> {
  await client.connect();
  try {
    await client.query('SELECT pg_advisory_lock($1)', [MIGRATION_LOCK_KEY]);
    await operation(client);
  } finally {
    await client.end();
  }
}

/**
 * Applies the pending SQL migrations of `packages/db/drizzle` through `client`,
 * which must not be connected yet and is closed afterwards.
 */
export async function applyMigrations(client: pg.Client): Promise<void> {
  await withMigrationLock(client, migrateLocked);
}

/**
 * Applies the pending SQL migrations of `packages/db/drizzle`. Safe to call
 * repeatedly and from several processes at once: an advisory lock serializes
 * concurrent runs, and already applied migrations are skipped.
 */
export async function runMigrations(url: string): Promise<void> {
  await applyMigrations(
    new pg.Client({ connectionString: url, application_name: 'authbase-migrate' }),
  );
}

/**
 * Drops every object of the database, then applies all migrations again.
 * Destroys all data: development and test databases only.
 *
 * Takes the client, not a URL, and does everything on its single connection:
 * the database erased is the one the caller inspected on that client.
 */
export async function resetDatabase(client: pg.Client): Promise<void> {
  await withMigrationLock(client, async (connected) => {
    await connected.query(
      `DROP SCHEMA IF EXISTS drizzle CASCADE;
       DROP SCHEMA IF EXISTS public CASCADE;
       CREATE SCHEMA public;
       GRANT USAGE ON SCHEMA public TO PUBLIC;`,
    );
    await migrateLocked(connected);
  });
}
