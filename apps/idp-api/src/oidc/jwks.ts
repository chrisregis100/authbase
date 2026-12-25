import {
  createMasterKeyring,
  decryptAtRest,
  parsePrivateSigningJwk,
  signingKeyAad,
  toPublicSigningJwk,
  type PrivateSigningJwk,
  type PublicSigningJwk,
} from '@authbase/crypto';
import { signingKeys, type Database } from '@authbase/db';
import { inArray } from 'drizzle-orm';
import type { Logger } from 'pino';

const PUBLISHED_STATUSES = ['next', 'active', 'verify_only'] as const;

export interface LoadedSigningKey {
  readonly kid: string;
  readonly status: (typeof PUBLISHED_STATUSES)[number];
  readonly privateJwk: PrivateSigningJwk;
  readonly publicJwk: PublicSigningJwk;
}

export interface JwksLoadInput {
  readonly db: Database;
  readonly masterKeys: ReadonlyMap<number, Uint8Array>;
  readonly activeEncryptionKeyVersion: number;
  readonly logger: Logger;
}

export async function loadPublishedSigningKeys(input: JwksLoadInput): Promise<LoadedSigningKey[]> {
  const rows = await input.db
    .select({
      kid: signingKeys.kid,
      status: signingKeys.status,
      publicJwk: signingKeys.publicJwk,
      privateKeyEncrypted: signingKeys.privateKeyEncrypted,
    })
    .from(signingKeys)
    .where(inArray(signingKeys.status, [...PUBLISHED_STATUSES]));

  const keyring = createMasterKeyring({
    activeVersion: input.activeEncryptionKeyVersion,
    keys: input.masterKeys,
  });

  const loaded: LoadedSigningKey[] = [];
  for (const row of rows) {
    if (row.status !== 'next' && row.status !== 'active' && row.status !== 'verify_only') {
      continue;
    }
    const key = decryptPublishedKey(
      {
        kid: row.kid,
        status: row.status,
        publicJwk: row.publicJwk,
        privateKeyEncrypted: row.privateKeyEncrypted,
      },
      keyring,
      input.logger,
    );
    if (key !== undefined) {
      loaded.push(key);
    }
  }

  loaded.sort((left, right) => statusRank(left.status) - statusRank(right.status));
  return loaded;
}

export function toPublicJwksDocument(keys: readonly LoadedSigningKey[]): {
  keys: PublicSigningJwk[];
} {
  return { keys: keys.map((key) => key.publicJwk) };
}

export function hasActiveSigningKey(keys: readonly LoadedSigningKey[]): boolean {
  return keys.some((key) => key.status === 'active');
}

function decryptPublishedKey(
  row: {
    kid: string;
    status: 'next' | 'active' | 'verify_only';
    publicJwk: unknown;
    privateKeyEncrypted: string;
  },
  keyring: ReturnType<typeof createMasterKeyring>,
  logger: Logger,
): LoadedSigningKey | undefined {
  try {
    const plaintext = decryptAtRest(row.privateKeyEncrypted, signingKeyAad(row.kid), keyring);
    const privateJwk = parsePrivateSigningJwk(plaintext.toString('utf8'));
    if (privateJwk.kid !== row.kid) {
      logger.warn({ kid: row.kid }, 'signing key kid mismatch');
      return undefined;
    }
    const derived = toPublicSigningJwk(privateJwk);
    const stored = toPublicSigningJwk(row.publicJwk);
    if (JSON.stringify(derived) !== JSON.stringify(stored)) {
      logger.warn({ kid: row.kid }, 'signing key public JWK mismatch');
      return undefined;
    }
    return {
      kid: row.kid,
      status: row.status,
      privateJwk,
      publicJwk: derived,
    };
  } catch {
    logger.warn({ kid: row.kid }, 'signing key could not be loaded');
    return undefined;
  }
}

function statusRank(status: LoadedSigningKey['status']): number {
  if (status === 'active') {
    return 0;
  }
  if (status === 'next') {
    return 1;
  }
  return 2;
}
