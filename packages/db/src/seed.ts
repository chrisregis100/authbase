import {
  createMasterKeyring,
  encryptAtRest,
  generateSigningKey,
  hashClientSecret,
  hashPassword,
  signingKeyAad,
} from '@authbase/crypto';
import { and, eq, sql } from 'drizzle-orm';
import { drizzle } from 'drizzle-orm/node-postgres';
import type pg from 'pg';

import {
  LOCAL_DEV_ADMIN_EMAIL,
  LOCAL_DEV_ADMIN_NAME,
  LOCAL_DEV_ADMIN_PASSWORD,
  LOCAL_DEV_CLIENT_SECRET_PEPPER,
  LOCAL_DEV_DEMO_APP_1_CLIENT_ID,
  LOCAL_DEV_DEMO_APP_1_CLIENT_SECRET,
  LOCAL_DEV_DEMO_APP_2_CLIENT_ID,
  LOCAL_DEV_DEMO_APP_2_CLIENT_SECRET,
  LOCAL_DEV_MASTER_ENCRYPTION_KEY_V1,
  LOCAL_DEV_USER_EMAIL,
  LOCAL_DEV_USER_NAME,
  LOCAL_DEV_USER_PASSWORD,
} from './dev-credentials.js';
import { newId } from './ids.js';
import * as schema from './schema/index.js';
import { oauthClients, signingKeys, users } from './schema/index.js';

import type { DatabaseExecutor } from './client.js';
import type { SigningKeyAlgorithm } from './schema/signing-keys.js';

/** Schema default of `signing_keys.algorithm`, and the `id_token` default of the specification. */
export const DEFAULT_SIGNING_ALGORITHM: SigningKeyAlgorithm = 'RS256';

const HEX_32_BYTES = /^[0-9a-fA-F]{64}$/;
const ROTATION_PERIOD_MS = 90 * 24 * 60 * 60 * 1000;

export interface DevelopmentSeedSecrets {
  readonly masterEncryptionKeyV1: Uint8Array;
  readonly clientSecretPepper: Uint8Array;
}

function refuseSecret(name: string): never {
  throw new Error(`${name} must be 64 hexadecimal characters (32 bytes).`);
}

function decodeHex32(name: string, value: string): Uint8Array {
  if (!HEX_32_BYTES.test(value)) {
    refuseSecret(name);
  }
  return Uint8Array.from(Buffer.from(value, 'hex'));
}

/**
 * Reads `MASTER_ENCRYPTION_KEY_V1` and `CLIENT_SECRET_PEPPER`. When a variable
 * is absent, the throwaway local value of `dev-credentials.ts` is used.
 * Refusal messages name the variable and never quote its value.
 */
export function resolveDevelopmentSeedSecrets(
  env: Readonly<Record<string, string | undefined>>,
): DevelopmentSeedSecrets {
  return {
    masterEncryptionKeyV1: decodeHex32(
      'MASTER_ENCRYPTION_KEY_V1',
      env.MASTER_ENCRYPTION_KEY_V1 ?? LOCAL_DEV_MASTER_ENCRYPTION_KEY_V1,
    ),
    clientSecretPepper: decodeHex32(
      'CLIENT_SECRET_PEPPER',
      env.CLIENT_SECRET_PEPPER ?? LOCAL_DEV_CLIENT_SECRET_PEPPER,
    ),
  };
}

async function findUserIdByEmail(db: DatabaseExecutor, email: string): Promise<string | undefined> {
  const rows = await db
    .select({ id: users.id })
    .from(users)
    .where(sql`lower(${users.email}) = ${email}`)
    .limit(1);
  return rows[0]?.id;
}

async function ensureUser(
  db: DatabaseExecutor,
  values: {
    email: string;
    password: string;
    name: string;
    role: 'admin' | 'user';
    emailVerifiedAt: Date | null;
  },
): Promise<string> {
  const existing = await findUserIdByEmail(db, values.email);
  if (existing !== undefined) {
    return existing;
  }
  const id = newId();
  await db.insert(users).values({
    id,
    email: values.email,
    passwordHash: await hashPassword(values.password),
    name: values.name,
    role: values.role,
    status: 'active',
    emailVerifiedAt: values.emailVerifiedAt,
  });
  return id;
}

async function hasSigningKey(
  db: DatabaseExecutor,
  algorithm: SigningKeyAlgorithm,
  status: 'active' | 'next',
): Promise<boolean> {
  const rows = await db
    .select({ id: signingKeys.id })
    .from(signingKeys)
    .where(and(eq(signingKeys.algorithm, algorithm), eq(signingKeys.status, status)))
    .limit(1);
  return rows[0] !== undefined;
}

async function insertSigningKey(
  db: DatabaseExecutor,
  algorithm: SigningKeyAlgorithm,
  status: 'active' | 'next',
  secrets: DevelopmentSeedSecrets,
  now: Date,
): Promise<void> {
  const generated = await generateSigningKey(algorithm);
  const keyring = createMasterKeyring({
    activeVersion: 1,
    keys: new Map([[1, secrets.masterEncryptionKeyV1]]),
  });
  const sealed = encryptAtRest(
    generated.serializedPrivateJwk,
    signingKeyAad(generated.kid),
    keyring,
  );
  await db.insert(signingKeys).values({
    id: newId(),
    kid: generated.kid,
    algorithm: generated.algorithm,
    publicJwk: generated.publicJwk,
    privateKeyEncrypted: sealed.envelope,
    encryptionKeyVersion: sealed.keyVersion,
    status,
    activatedAt: status === 'active' ? now : null,
    expiresAt: status === 'active' ? new Date(now.getTime() + ROTATION_PERIOD_MS) : null,
  });
}

async function ensureSigningKeys(
  db: DatabaseExecutor,
  secrets: DevelopmentSeedSecrets,
  now: Date,
): Promise<void> {
  if (!(await hasSigningKey(db, DEFAULT_SIGNING_ALGORITHM, 'active'))) {
    await insertSigningKey(db, DEFAULT_SIGNING_ALGORITHM, 'active', secrets, now);
  }
  if (!(await hasSigningKey(db, DEFAULT_SIGNING_ALGORITHM, 'next'))) {
    await insertSigningKey(db, DEFAULT_SIGNING_ALGORITHM, 'next', secrets, now);
  }
}

async function ensureClient(
  db: DatabaseExecutor,
  values: {
    clientId: string;
    clientSecret: string;
    name: string;
    isFirstParty: boolean;
    requireConsent: boolean;
    redirectUris: readonly string[];
    postLogoutRedirectUris: readonly string[];
    createdBy: string;
  },
  pepper: Uint8Array,
): Promise<void> {
  const existing = await db
    .select({ id: oauthClients.id })
    .from(oauthClients)
    .where(eq(oauthClients.clientId, values.clientId))
    .limit(1);
  if (existing[0] !== undefined) {
    return;
  }
  await db.insert(oauthClients).values({
    id: newId(),
    clientId: values.clientId,
    clientSecretHash: hashClientSecret(values.clientSecret, pepper),
    name: values.name,
    clientType: 'confidential',
    isFirstParty: values.isFirstParty,
    requireConsent: values.requireConsent,
    requirePkce: true,
    redirectUris: [...values.redirectUris],
    postLogoutRedirectUris: [...values.postLogoutRedirectUris],
    allowedScopes: ['openid', 'profile', 'email', 'offline_access'],
    grantTypes: ['authorization_code', 'refresh_token'],
    status: 'active',
    createdBy: values.createdBy,
  });
}

/**
 * Inserts the development accounts, signing keys and demo OAuth clients.
 * Safe to call again: existing rows identified by email, algorithm+status or
 * `client_id` are left unchanged.
 */
export async function seedDevelopmentData(
  db: DatabaseExecutor,
  secrets: DevelopmentSeedSecrets,
  now: Date = new Date(),
): Promise<void> {
  await db.transaction(async (tx) => {
    const adminId = await ensureUser(tx, {
      email: LOCAL_DEV_ADMIN_EMAIL,
      password: LOCAL_DEV_ADMIN_PASSWORD,
      name: LOCAL_DEV_ADMIN_NAME,
      role: 'admin',
      emailVerifiedAt: now,
    });
    await ensureUser(tx, {
      email: LOCAL_DEV_USER_EMAIL,
      password: LOCAL_DEV_USER_PASSWORD,
      name: LOCAL_DEV_USER_NAME,
      role: 'user',
      emailVerifiedAt: now,
    });
    await ensureSigningKeys(tx, secrets, now);
    await ensureClient(
      tx,
      {
        clientId: LOCAL_DEV_DEMO_APP_1_CLIENT_ID,
        clientSecret: LOCAL_DEV_DEMO_APP_1_CLIENT_SECRET,
        name: 'Demo App 1',
        isFirstParty: false,
        requireConsent: true,
        redirectUris: [
          'http://localhost:3001/api/auth/callback',
          'http://127.0.0.1:3001/api/auth/callback',
        ],
        postLogoutRedirectUris: ['http://localhost:3001', 'http://127.0.0.1:3001'],
        createdBy: adminId,
      },
      secrets.clientSecretPepper,
    );
    await ensureClient(
      tx,
      {
        clientId: LOCAL_DEV_DEMO_APP_2_CLIENT_ID,
        clientSecret: LOCAL_DEV_DEMO_APP_2_CLIENT_SECRET,
        name: 'Demo App 2',
        isFirstParty: true,
        requireConsent: false,
        redirectUris: [
          'http://localhost:3002/api/auth/callback',
          'http://127.0.0.1:3002/api/auth/callback',
        ],
        postLogoutRedirectUris: ['http://localhost:3002', 'http://127.0.0.1:3002'],
        createdBy: adminId,
      },
      secrets.clientSecretPepper,
    );
  });
}

/**
 * Connects `client`, seeds the development data, then closes the client.
 * `client` must not be connected yet.
 */
export async function applyDevelopmentSeed(
  client: pg.Client,
  env: Readonly<Record<string, string | undefined>>,
): Promise<void> {
  const secrets = resolveDevelopmentSeedSecrets(env);
  await client.connect();
  try {
    await seedDevelopmentData(drizzle({ client, schema }), secrets);
  } finally {
    await client.end();
  }
}
