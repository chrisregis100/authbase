import { generateKeyPairSync } from 'node:crypto';

import { eq } from 'drizzle-orm';
import { describe, expect, it } from 'vitest';

import { signingKeys } from '../../src/index.js';
import type { NewSigningKey } from '../../src/index.js';

import {
  SEALED_EC_V1,
  SEALED_EC_V12,
  EC_PUBLIC_JWK,
  SEALED_RSA_V1,
  RSA_PUBLIC_JWK,
} from './support/crypto-samples.js';
import { insertSigningKey } from './support/fixtures.js';
import { expectViolation, useDatabase } from './support/harness.js';

// Specification 1.3.0, section 5.2 table 8 (A23), findings D-1, D-4 and X-3.
// A JWKS endpoint that serves `public_jwk` as stored publishes whatever the
// column holds: the database refuses anything but the public JWK rebuilt from
// the row. N1 to N11 live in `signing-key-public-jwk.test.ts`.

const db = useDatabase();

const PUBLIC_JWK = 'signing_keys_public_jwk_check';
const ENVELOPE = 'signing_keys_private_key_encrypted_check';

// Generated for each run and never stored: the tests below must fail to insert them.
function privateEcJwk(kid: string) {
  const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  return { ...privateKey.export({ format: 'jwk' }), kid, alg: 'ES256', use: 'sig' };
}

function privateRsaJwk(kid: string) {
  const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  return { ...privateKey.export({ format: 'jwk' }), kid, alg: 'RS256', use: 'sig' };
}

/** A row that is valid except for the `public_jwk` under test. */
function ecKeyWith(publicJwk: unknown, kid = EC_PUBLIC_JWK.kid): Partial<NewSigningKey> {
  return { kid, algorithm: 'ES256', publicJwk: publicJwk as never };
}

describe('signing_keys.public_jwk', () => {
  it('accepts the RS256 and ES256 keys produced by generateSigningKey()', async () => {
    await expect(
      insertSigningKey(db, {
        kid: RSA_PUBLIC_JWK.kid,
        algorithm: 'RS256',
        publicJwk: RSA_PUBLIC_JWK,
        privateKeyEncrypted: SEALED_RSA_V1,
      }),
    ).resolves.toMatchObject({ kid: RSA_PUBLIC_JWK.kid, publicJwk: RSA_PUBLIC_JWK });
    await expect(
      insertSigningKey(db, {
        kid: EC_PUBLIC_JWK.kid,
        algorithm: 'ES256',
        publicJwk: EC_PUBLIC_JWK,
        privateKeyEncrypted: SEALED_EC_V1,
      }),
    ).resolves.toMatchObject({ kid: EC_PUBLIC_JWK.kid, publicJwk: EC_PUBLIC_JWK });
  });

  it('refuses a complete private EC JWK', async () => {
    const jwk = privateEcJwk(EC_PUBLIC_JWK.kid);
    expect(Object.keys(jwk).toSorted()).toEqual(['alg', 'crv', 'd', 'kid', 'kty', 'use', 'x', 'y']);

    await expectViolation(insertSigningKey(db, ecKeyWith(jwk)), 'check', PUBLIC_JWK);
  });

  it('refuses a complete private RSA JWK', async () => {
    const jwk = privateRsaJwk(RSA_PUBLIC_JWK.kid);
    expect(Object.keys(jwk)).toEqual(expect.arrayContaining(['d', 'p', 'q', 'dp', 'dq', 'qi']));

    await expectViolation(
      insertSigningKey(db, { kid: jwk.kid, algorithm: 'RS256', publicJwk: jwk as never }),
      'check',
      PUBLIC_JWK,
    );
  });

  it.each(['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k', 'key_ops', 'x5c', 'D'])(
    'refuses a public JWK with the extra member "%s"',
    async (member) => {
      await expectViolation(
        insertSigningKey(db, ecKeyWith({ ...EC_PUBLIC_JWK, [member]: 'AQAB' })),
        'check',
        PUBLIC_JWK,
      );
    },
  );

  // What a double serialisation stores: a JSON string, on which a test of the
  // top-level keys finds nothing.
  it('refuses a JSON string that contains a private JWK', async () => {
    const serialized = JSON.stringify(privateEcJwk(EC_PUBLIC_JWK.kid));

    await expectViolation(insertSigningKey(db, ecKeyWith(serialized)), 'check', PUBLIC_JWK);
  });

  it('refuses a JSON string that contains a public JWK', async () => {
    await expectViolation(
      insertSigningKey(db, ecKeyWith(JSON.stringify(EC_PUBLIC_JWK))),
      'check',
      PUBLIC_JWK,
    );
  });

  it('refuses an array, whether it holds a private or a public JWK', async () => {
    await expectViolation(
      insertSigningKey(db, ecKeyWith([privateEcJwk(EC_PUBLIC_JWK.kid)])),
      'check',
      PUBLIC_JWK,
    );
    await expectViolation(insertSigningKey(db, ecKeyWith([EC_PUBLIC_JWK])), 'check', PUBLIC_JWK);
  });

  it.each([
    ['an empty array', []],
    ['a number', 42],
    ['a boolean', true],
    ['an empty object', {}],
  ])('refuses %s', async (_label, value) => {
    await expectViolation(insertSigningKey(db, ecKeyWith(value)), 'check', PUBLIC_JWK);
  });

  it('refuses a JWK whose kid is not the kid of the row', async () => {
    await expectViolation(
      insertSigningKey(db, ecKeyWith(EC_PUBLIC_JWK, 'ab_k_20261225_anotherKeyId')),
      'check',
      PUBLIC_JWK,
    );
  });

  it('refuses a JWK whose alg is not the algorithm of the row', async () => {
    await expectViolation(
      insertSigningKey(db, {
        kid: EC_PUBLIC_JWK.kid,
        algorithm: 'RS256',
        publicJwk: EC_PUBLIC_JWK,
      }),
      'check',
      PUBLIC_JWK,
    );
    await expectViolation(
      insertSigningKey(db, ecKeyWith({ ...EC_PUBLIC_JWK, alg: 'RS256' })),
      'check',
      PUBLIC_JWK,
    );
  });

  // `public_jwk->>'kid'` is NULL in each of these rows, and `NULL = kid` is
  // NULL, which a CHECK accepts.
  it.each([
    ['no kid', { ...EC_PUBLIC_JWK, kid: undefined }],
    ['a null kid', { ...EC_PUBLIC_JWK, kid: null }],
    ['no alg', { ...EC_PUBLIC_JWK, alg: undefined }],
    ['a null alg', { ...EC_PUBLIC_JWK, alg: null }],
  ])('refuses a JWK with %s', async (_label, jwk) => {
    await expectViolation(insertSigningKey(db, ecKeyWith(jwk)), 'check', PUBLIC_JWK);
  });

  it('refuses a kid or an alg that is not a JSON string', async () => {
    await expectViolation(
      insertSigningKey(db, ecKeyWith({ ...EC_PUBLIC_JWK, kid: [EC_PUBLIC_JWK.kid] })),
      'check',
      PUBLIC_JWK,
    );
    await expectViolation(
      insertSigningKey(db, ecKeyWith({ ...EC_PUBLIC_JWK, alg: { name: 'ES256' } })),
      'check',
      PUBLIC_JWK,
    );
  });

  it('refuses an update that breaks the link between the row and its JWK', async () => {
    const key = await insertSigningKey(db, { algorithm: 'ES256' });
    const stored = eq(signingKeys.id, key.id);

    await expectViolation(
      db.update(signingKeys).set({ kid: 'ab_k_20261225_renamedAlone' }).where(stored),
      'check',
      PUBLIC_JWK,
    );
    await expectViolation(
      db.update(signingKeys).set({ algorithm: 'RS256' }).where(stored),
      'check',
      PUBLIC_JWK,
    );
    await expectViolation(
      db
        .update(signingKeys)
        .set({ publicJwk: privateEcJwk(key.kid) as never })
        .where(stored),
      'check',
      PUBLIC_JWK,
    );
  });
});

describe('signing_keys.private_key_encrypted', () => {
  function ecKeyUnder(
    privateKeyEncrypted: string,
    encryptionKeyVersion: number | null,
  ): Partial<NewSigningKey> {
    return {
      algorithm: 'ES256',
      privateKeyEncrypted,
      encryptionKeyVersion: encryptionKeyVersion as never,
    };
  }

  const [version, iv, tag, ciphertext] = SEALED_EC_V1.split(':') as [
    string,
    string,
    string,
    string,
  ];

  it('accepts the envelopes produced by encryptAtRest() with the version they were sealed under', async () => {
    await expect(insertSigningKey(db, ecKeyUnder(SEALED_EC_V1, 1))).resolves.toMatchObject({
      encryptionKeyVersion: 1,
    });
    await expect(insertSigningKey(db, ecKeyUnder(SEALED_EC_V12, 12))).resolves.toMatchObject({
      privateKeyEncrypted: SEALED_EC_V12,
      encryptionKeyVersion: 12,
    });
    await expect(
      insertSigningKey(db, { privateKeyEncrypted: SEALED_RSA_V1 }),
    ).resolves.toMatchObject({ encryptionKeyVersion: 1 });
  });

  it('refuses the private JWK in clear', async () => {
    const serialized = JSON.stringify(privateEcJwk(EC_PUBLIC_JWK.kid));

    await expectViolation(insertSigningKey(db, ecKeyUnder(serialized, 1)), 'check', ENVELOPE);
  });

  it.each([
    ['sealed under version 1 and recorded as version 2', SEALED_EC_V1, 2],
    ['sealed under version 12 and recorded as version 1', SEALED_EC_V12, 1],
    ['sealed under version 12 and recorded as version 2', SEALED_EC_V12, 2],
    ['sealed under version 1 and recorded as version 12', SEALED_EC_V1, 12],
    // The format is all that refuses these: the version they carry is the recorded one.
    ['of version 0 recorded as version 0', ['v0', iv, tag, ciphertext].join(':'), 0],
    ['of version -1 recorded as version -1', ['v-1', iv, tag, ciphertext].join(':'), -1],
  ])('refuses an envelope %s', async (_label, envelope, recorded) => {
    await expectViolation(insertSigningKey(db, ecKeyUnder(envelope, recorded)), 'check', ENVELOPE);
  });

  it.each([
    ['without version', [iv, tag, ciphertext].join(':')],
    ['without ciphertext', [version, iv, tag].join(':')],
    ['with an empty ciphertext', [version, iv, tag, ''].join(':')],
    ['with a fifth segment', [version, iv, tag, ciphertext, ciphertext].join(':')],
    ['after a segment that carries the recorded version', `${version}:${SEALED_EC_V1}`],
    ['of version 0', ['v0', iv, tag, ciphertext].join(':')],
    ['with a zero-padded version', ['v01', iv, tag, ciphertext].join(':')],
    ['with an uppercase prefix', ['V1', iv, tag, ciphertext].join(':')],
    ['with an IV of 15 characters', [version, iv.slice(1), tag, ciphertext].join(':')],
    ['with an IV of 17 characters', [version, `${iv}A`, tag, ciphertext].join(':')],
    ['with a tag of 21 characters', [version, iv, tag.slice(1), ciphertext].join(':')],
    ['with a tag of 23 characters', [version, iv, `${tag}A`, ciphertext].join(':')],
    ['with a padded ciphertext', `${SEALED_EC_V1}=`],
    ['in standard base64', [version, iv, tag, `${ciphertext}+/`].join(':')],
    ['followed by a line feed', `${SEALED_EC_V1}\n`],
    ['after a line feed', `\n${SEALED_EC_V1}`],
    ['that is empty', ''],
  ])('refuses an envelope %s', async (_label, envelope) => {
    await expectViolation(insertSigningKey(db, ecKeyUnder(envelope, 1)), 'check', ENVELOPE);
  });

  // `'v' || NULL` is NULL: without NOT NULL, the CHECK would accept any envelope.
  it('refuses a NULL key version', async () => {
    await expectViolation(insertSigningKey(db, ecKeyUnder(SEALED_EC_V1, null)), 'notNull');
  });

  it('refuses a master key rotation that updates the version without the envelope, or the reverse', async () => {
    const key = await insertSigningKey(db, ecKeyUnder(SEALED_EC_V1, 1));
    const stored = eq(signingKeys.id, key.id);

    await expectViolation(
      db.update(signingKeys).set({ encryptionKeyVersion: 12 }).where(stored),
      'check',
      ENVELOPE,
    );
    await expectViolation(
      db.update(signingKeys).set({ privateKeyEncrypted: SEALED_EC_V12 }).where(stored),
      'check',
      ENVELOPE,
    );
    await expect(
      db
        .update(signingKeys)
        .set({ privateKeyEncrypted: SEALED_EC_V12, encryptionKeyVersion: 12 })
        .where(stored)
        .returning({ version: signingKeys.encryptionKeyVersion }),
    ).resolves.toEqual([{ version: 12 }]);
  });
});
