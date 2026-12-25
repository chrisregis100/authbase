import {
  createMasterKeyring,
  decryptAtRest,
  parsePrivateSigningJwk,
  signingKeyAad,
  toPublicSigningJwk,
  verifyClientSecret,
  verifyPassword,
} from '@authbase/crypto';
import { eq } from 'drizzle-orm';
import pg from 'pg';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { resolveCliConfig } from '../../src/cli-config.js';
import {
  LOCAL_DEV_ADMIN_EMAIL,
  LOCAL_DEV_ADMIN_PASSWORD,
  LOCAL_DEV_CLIENT_SECRET_PEPPER,
  LOCAL_DEV_DEMO_APP_1_CLIENT_ID,
  LOCAL_DEV_DEMO_APP_1_CLIENT_SECRET,
  LOCAL_DEV_DEMO_APP_2_CLIENT_ID,
  LOCAL_DEV_DEMO_APP_2_CLIENT_SECRET,
  LOCAL_DEV_MASTER_ENCRYPTION_KEY_V1,
  LOCAL_DEV_USER_EMAIL,
  LOCAL_DEV_USER_PASSWORD,
} from '../../src/dev-credentials.js';
import { createDatabase, oauthClients, signingKeys, users } from '../../src/index.js';
import { applyMigrations, resetDatabase } from '../../src/migrate.js';
import { applyDevelopmentSeed } from '../../src/seed.js';

import { createTestDatabase } from './support/test-database.js';
import type { TestDatabase } from './support/test-database.js';

function cliClient(command: 'migrate' | 'reset' | 'seed', url: string): pg.Client {
  const result = resolveCliConfig([command, '--allow-remote'], { DATABASE_URL: url });
  if (!result.ok) {
    throw new Error(result.message);
  }
  return result.config.client;
}

async function listTables(url: string): Promise<string[]> {
  const client = new pg.Client({ connectionString: url });
  await client.connect();
  try {
    const rows = await client.query<{ tablename: string }>(
      `SELECT tablename FROM pg_tables WHERE schemaname = 'public' ORDER BY tablename`,
    );
    return rows.rows.map((row) => row.tablename);
  } finally {
    await client.end();
  }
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

describe('development seed', () => {
  let database: TestDatabase;

  beforeEach(async () => {
    database = await createTestDatabase();
    await applyMigrations(cliClient('migrate', database.url));
  });

  afterEach(async () => {
    await database.drop();
  });

  it('inserts the accounts, keys and clients, stays replayable, and reset still works', async () => {
    await applyDevelopmentSeed(cliClient('seed', database.url), { NODE_ENV: 'test' });

    const connection = createDatabase(database.url, { maxConnections: 2 });
    try {
      const firstUsers = await connection.db.select().from(users);
      const firstKeys = await connection.db.select().from(signingKeys);
      const firstClients = await connection.db.select().from(oauthClients);

      expect(firstUsers).toHaveLength(2);
      expect(firstKeys).toHaveLength(2);
      expect(firstClients).toHaveLength(2);

      const admin = firstUsers.find((row) => row.email === LOCAL_DEV_ADMIN_EMAIL);
      const user = firstUsers.find((row) => row.email === LOCAL_DEV_USER_EMAIL);
      expect(admin?.role).toBe('admin');
      expect(admin?.status).toBe('active');
      expect(user?.role).toBe('user');
      expect(user?.status).toBe('active');
      expect(user?.emailVerifiedAt).toBeInstanceOf(Date);
      await expect(
        verifyPassword(LOCAL_DEV_ADMIN_PASSWORD, admin?.passwordHash ?? ''),
      ).resolves.toBe(true);
      await expect(verifyPassword(LOCAL_DEV_USER_PASSWORD, user?.passwordHash ?? '')).resolves.toBe(
        true,
      );

      const active = firstKeys.find((row) => row.status === 'active');
      const next = firstKeys.find((row) => row.status === 'next');
      expect(active?.algorithm).toBe('RS256');
      expect(next?.algorithm).toBe('RS256');
      expect(active?.encryptionKeyVersion).toBe(1);
      expect(next?.encryptionKeyVersion).toBe(1);

      const keyring = createMasterKeyring({
        activeVersion: 1,
        keys: new Map([
          [1, Uint8Array.from(Buffer.from(LOCAL_DEV_MASTER_ENCRYPTION_KEY_V1, 'hex'))],
        ]),
      });
      for (const row of firstKeys) {
        const plaintext = decryptAtRest(
          row.privateKeyEncrypted,
          signingKeyAad(row.kid),
          keyring,
        ).toString('utf8');
        const privateJwk = parsePrivateSigningJwk(plaintext);
        expect(toPublicSigningJwk(privateJwk)).toEqual(row.publicJwk);
        expect(privateJwk.kid).toBe(row.kid);
      }

      const pepper = Uint8Array.from(Buffer.from(LOCAL_DEV_CLIENT_SECRET_PEPPER, 'hex'));
      const demo1 = firstClients.find((row) => row.clientId === LOCAL_DEV_DEMO_APP_1_CLIENT_ID);
      const demo2 = firstClients.find((row) => row.clientId === LOCAL_DEV_DEMO_APP_2_CLIENT_ID);
      expect(demo1).toMatchObject({
        clientType: 'confidential',
        isFirstParty: false,
        requireConsent: true,
        redirectUris: [
          'http://localhost:3001/api/auth/callback',
          'http://127.0.0.1:3001/api/auth/callback',
        ],
        postLogoutRedirectUris: ['http://localhost:3001', 'http://127.0.0.1:3001'],
      });
      expect(demo2).toMatchObject({
        clientType: 'confidential',
        isFirstParty: true,
        requireConsent: false,
        redirectUris: [
          'http://localhost:3002/api/auth/callback',
          'http://127.0.0.1:3002/api/auth/callback',
        ],
        postLogoutRedirectUris: ['http://localhost:3002', 'http://127.0.0.1:3002'],
      });
      expect(
        verifyClientSecret(
          LOCAL_DEV_DEMO_APP_1_CLIENT_SECRET,
          demo1?.clientSecretHash ?? '',
          pepper,
        ),
      ).toBe(true);
      expect(
        verifyClientSecret(
          LOCAL_DEV_DEMO_APP_2_CLIENT_SECRET,
          demo2?.clientSecretHash ?? '',
          pepper,
        ),
      ).toBe(true);

      await applyDevelopmentSeed(cliClient('seed', database.url), { NODE_ENV: 'test' });

      const secondUsers = await connection.db.select().from(users);
      const secondKeys = await connection.db.select().from(signingKeys);
      const secondClients = await connection.db.select().from(oauthClients);
      expect(secondUsers.map((row) => row.id).toSorted()).toEqual(
        firstUsers.map((row) => row.id).toSorted(),
      );
      expect(secondKeys.map((row) => row.kid).toSorted()).toEqual(
        firstKeys.map((row) => row.kid).toSorted(),
      );
      expect(secondClients.map((row) => row.clientId).toSorted()).toEqual(
        firstClients.map((row) => row.clientId).toSorted(),
      );
      expect(secondUsers).toHaveLength(2);
      expect(secondKeys).toHaveLength(2);
      expect(secondClients).toHaveLength(2);

      const activeAfter = await connection.db
        .select()
        .from(signingKeys)
        .where(eq(signingKeys.status, 'active'));
      expect(activeAfter).toHaveLength(1);
    } finally {
      await connection.close();
    }

    await resetDatabase(cliClient('reset', database.url));
    await expect(listTables(database.url)).resolves.toEqual(TABLES);

    const afterReset = createDatabase(database.url, { maxConnections: 1 });
    try {
      await expect(afterReset.db.select().from(users)).resolves.toEqual([]);
    } finally {
      await afterReset.close();
    }

    await applyMigrations(cliClient('migrate', database.url));
    await expect(listTables(database.url)).resolves.toEqual(TABLES);
  }, 60_000);
});
