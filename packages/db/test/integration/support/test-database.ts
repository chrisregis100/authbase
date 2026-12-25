import { randomBytes } from 'node:crypto';

import pg from 'pg';

import { LOCAL_DEV_DATABASE_URL } from '../../../src/cli-config.js';

export interface TestDatabase {
  url: string;
  drop: () => Promise<void>;
}

async function runOnServer(serverUrl: string, statement: string): Promise<void> {
  const client = new pg.Client({ connectionString: serverUrl });
  await client.connect();
  try {
    await client.query(statement);
  } finally {
    await client.end();
  }
}

/**
 * Creates an empty, uniquely named database on the server designated by
 * `DATABASE_URL` (default: the local stack). The database named in that URL is
 * only used to connect and is never modified.
 */
export async function createTestDatabase(): Promise<TestDatabase> {
  const serverUrl = process.env.DATABASE_URL ?? LOCAL_DEV_DATABASE_URL;
  const name = `authbase_test_${randomBytes(6).toString('hex')}`;
  await runOnServer(serverUrl, `CREATE DATABASE ${name}`);

  const url = new URL(serverUrl);
  url.pathname = `/${name}`;

  return {
    url: url.toString(),
    drop: () => runOnServer(serverUrl, `DROP DATABASE IF EXISTS ${name} WITH (FORCE)`),
  };
}
