import {
  createMasterKeyring,
  decryptAtRest,
  parsePrivateSigningJwk,
  signingKeyAad,
  toPublicSigningJwk,
} from '@authbase/crypto';
import { signingKeys } from '@authbase/db';
import type { Database } from '@authbase/db';
import { eq } from 'drizzle-orm';

export interface JwksProbeInput {
  readonly db: Database;
  readonly masterKeys: ReadonlyMap<number, Uint8Array>;
  readonly activeEncryptionKeyVersion: number;
}

/**
 * Ready when at least one `signing_keys` row is `active` and its private
 * envelope decrypts with the configured master key (`SEC-09`).
 */
export async function probeActiveJwks(input: JwksProbeInput): Promise<boolean> {
  const rows = await input.db
    .select({
      kid: signingKeys.kid,
      publicJwk: signingKeys.publicJwk,
      privateKeyEncrypted: signingKeys.privateKeyEncrypted,
    })
    .from(signingKeys)
    .where(eq(signingKeys.status, 'active'));

  if (rows.length === 0) {
    return false;
  }

  const keyring = createMasterKeyring({
    activeVersion: input.activeEncryptionKeyVersion,
    keys: input.masterKeys,
  });

  for (const row of rows) {
    if (isDecryptableActiveKey(row, keyring)) {
      return true;
    }
  }
  return false;
}

function isDecryptableActiveKey(
  row: {
    kid: string;
    publicJwk: unknown;
    privateKeyEncrypted: string;
  },
  keyring: ReturnType<typeof createMasterKeyring>,
): boolean {
  try {
    const plaintext = decryptAtRest(row.privateKeyEncrypted, signingKeyAad(row.kid), keyring);
    const privateJwk = parsePrivateSigningJwk(plaintext.toString('utf8'));
    if (privateJwk.kid !== row.kid) {
      return false;
    }
    const derived = toPublicSigningJwk(privateJwk);
    const stored = toPublicSigningJwk(row.publicJwk);
    return JSON.stringify(derived) === JSON.stringify(stored);
  } catch {
    return false;
  }
}
