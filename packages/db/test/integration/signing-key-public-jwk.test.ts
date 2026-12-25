import { generateKeyPairSync } from 'node:crypto';

import { sql } from 'drizzle-orm';
import pg from 'pg';
import { beforeAll, describe, expect, inject, it } from 'vitest';

import { newId } from '../../src/index.js';

import { SEALED_EC_V1, SEALED_RSA_V1 } from './support/crypto-samples.js';
import { expectViolation, useDatabase } from './support/harness.js';

// Specification 1.3.0, A23 and A24: N1 to N11. Each refusal is an otherwise
// valid row and must fail with 23514 on signing_keys_public_jwk_check.

const db = useDatabase();
const PUBLIC_JWK = 'signing_keys_public_jwk_check';

interface RsaPublicJwk {
  kty: 'RSA';
  kid: string;
  alg: 'RS256';
  use: 'sig';
  n: string;
  e: string;
}

interface EcPublicJwk {
  kty: 'EC';
  kid: string;
  alg: 'ES256';
  use: 'sig';
  crv: 'P-256';
  x: string;
  y: string;
}

interface RsaKey {
  kid: string;
  algorithm: 'RS256';
  publicJwk: RsaPublicJwk;
  privateJwk: Record<string, string>;
}

interface EcKey {
  kid: string;
  algorithm: 'ES256';
  publicJwk: EcPublicJwk;
  privateJwk: Record<string, string>;
}

function required(value: string | undefined, name: string): string {
  if (value === undefined) {
    throw new Error(`generated JWK is missing ${name}`);
  }
  return value;
}

/** Public JWK in the form `generateSigningKey` stores, from a freshly generated pair. */
function generateRsa(bits: 2048 | 3072 | 4096, kid: string): RsaKey {
  const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: bits });
  const pub = publicKey.export({ format: 'jwk' });
  const priv = privateKey.export({ format: 'jwk' });
  return {
    kid,
    algorithm: 'RS256',
    publicJwk: {
      kty: 'RSA',
      kid,
      alg: 'RS256',
      use: 'sig',
      n: required(pub.n, 'n'),
      e: required(pub.e, 'e'),
    },
    privateJwk: {
      kty: 'RSA',
      kid,
      alg: 'RS256',
      use: 'sig',
      n: required(priv.n, 'n'),
      e: required(priv.e, 'e'),
      d: required(priv.d, 'd'),
      p: required(priv.p, 'p'),
      q: required(priv.q, 'q'),
      dp: required(priv.dp, 'dp'),
      dq: required(priv.dq, 'dq'),
      qi: required(priv.qi, 'qi'),
    },
  };
}

function generateEc(kid: string): EcKey {
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const pub = publicKey.export({ format: 'jwk' });
  const priv = privateKey.export({ format: 'jwk' });
  return {
    kid,
    algorithm: 'ES256',
    publicJwk: {
      kty: 'EC',
      kid,
      alg: 'ES256',
      use: 'sig',
      crv: 'P-256',
      x: required(pub.x, 'x'),
      y: required(pub.y, 'y'),
    },
    privateJwk: {
      kty: 'EC',
      kid,
      alg: 'ES256',
      use: 'sig',
      crv: 'P-256',
      x: required(priv.x, 'x'),
      y: required(priv.y, 'y'),
      d: required(priv.d, 'd'),
    },
  };
}

function reverseMembers<T extends object>(value: T): T {
  return Object.fromEntries(Object.entries(value).reverse()) as T;
}

function without(value: object, member: string): Record<string, unknown> {
  return Object.fromEntries(Object.entries(value).filter(([name]) => name !== member));
}

function jsonOf(value: unknown): string {
  return typeof value === 'string' && value.startsWith('RAW:')
    ? value.slice(4)
    : JSON.stringify(value);
}

function envelopeFor(algorithm: string): string {
  return algorithm === 'ES256' ? SEALED_EC_V1 : SEALED_RSA_V1;
}

async function insertPublicJwk(
  kid: string,
  algorithm: string,
  publicJwk: unknown,
): Promise<unknown> {
  return db.execute(sql`
    INSERT INTO signing_keys (id, kid, algorithm, public_jwk, private_key_encrypted)
    VALUES (${newId()}, ${kid}, ${algorithm}, ${jsonOf(publicJwk)}::jsonb, ${envelopeFor(algorithm)})
  `);
}

async function refuse(kid: string, algorithm: string, publicJwk: unknown): Promise<void> {
  await expectViolation(insertPublicJwk(kid, algorithm, publicJwk), 'check', PUBLIC_JWK);
}

let rs2048: RsaKey;
let rs3072: RsaKey;
let rs4096: RsaKey;
let es256: EcKey;

beforeAll(() => {
  rs2048 = generateRsa(2048, 'ab_k_20261225_n2048xxxxxx');
  rs3072 = generateRsa(3072, 'ab_k_20261225_n3072xxxxxx');
  rs4096 = generateRsa(4096, 'ab_k_20261225_n4096xxxxxx');
  es256 = generateEc('ab_k_20261225_nes256xxxxx');
});

describe('N1: public JWKs of generateSigningKey are accepted', () => {
  it.each([
    ['RS256 2048', () => rs2048],
    ['RS256 3072', () => rs3072],
    ['RS256 4096', () => rs4096],
    ['ES256', () => es256],
  ] as const)('accepts a %s public JWK', async (_label, key) => {
    const generated = key();
    await expect(
      insertPublicJwk(generated.kid, generated.algorithm, generated.publicJwk),
    ).resolves.toBeDefined();
  });

  it.each([
    ['RS256 2048', () => rs2048],
    ['RS256 3072', () => rs3072],
    ['RS256 4096', () => rs4096],
    ['ES256', () => es256],
  ] as const)('accepts a %s public JWK whose members are in another order', async (_label, key) => {
    const generated = key();
    await expect(
      insertPublicJwk(generated.kid, generated.algorithm, reverseMembers(generated.publicJwk)),
    ).resolves.toBeDefined();
  });
});

describe('N2: a document that is not a public JWK object is refused', () => {
  it('refuses a JSON string that contains the private JWK', async () => {
    await refuse(rs3072.kid, 'RS256', JSON.stringify(rs3072.privateJwk));
  });

  it('refuses an array that contains the private JWK', async () => {
    await refuse(rs3072.kid, 'RS256', [rs3072.privateJwk]);
  });

  it('refuses JSON null', async () => {
    await refuse(rs3072.kid, 'RS256', null);
  });

  it('refuses a JSON number', async () => {
    await refuse(rs3072.kid, 'RS256', 1);
  });

  it('refuses a JSON boolean', async () => {
    await refuse(rs3072.kid, 'RS256', true);
  });

  it('refuses an empty object', async () => {
    await refuse(rs3072.kid, 'RS256', {});
  });
});

describe('N3: an extra member is refused', () => {
  it.each(['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k'] as const)(
    'refuses an RSA public JWK with the extra member "%s"',
    async (member) => {
      await refuse(rs3072.kid, 'RS256', {
        ...rs3072.publicJwk,
        [member]: rs3072.privateJwk[member] ?? 'AAAA',
      });
    },
  );

  it('refuses an RSA public JWK with the extra member "x"', async () => {
    await refuse(rs3072.kid, 'RS256', { ...rs3072.publicJwk, x: es256.publicJwk.x });
  });

  it('refuses an EC public JWK with the extra member "n"', async () => {
    await refuse(es256.kid, 'ES256', { ...es256.publicJwk, n: rs3072.publicJwk.n });
  });

  it('refuses an EC public JWK with the extra member "e"', async () => {
    await refuse(es256.kid, 'ES256', { ...es256.publicJwk, e: 'AQAB' });
  });

  it('refuses an extra member "key_ops"', async () => {
    await refuse(rs3072.kid, 'RS256', { ...rs3072.publicJwk, key_ops: ['verify'] });
  });

  it('refuses an extra member "x5c"', async () => {
    await refuse(rs3072.kid, 'RS256', { ...rs3072.publicJwk, x5c: ['MIIB'] });
  });

  it('refuses an extra member whose name is empty', async () => {
    await refuse(rs3072.kid, 'RS256', { ...rs3072.publicJwk, '': 'x' });
  });

  it('refuses an extra member "D"', async () => {
    await refuse(rs3072.kid, 'RS256', { ...rs3072.publicJwk, D: 'AAAA' });
  });

  it('refuses a complete private RSA JWK', async () => {
    await refuse(rs3072.kid, 'RS256', rs3072.privateJwk);
  });

  it('refuses a complete private EC JWK', async () => {
    await refuse(es256.kid, 'ES256', es256.privateJwk);
  });
});

describe('N4: a missing member is refused', () => {
  it.each(['kty', 'kid', 'alg', 'use', 'n', 'e'] as const)(
    'refuses an RSA JWK without "%s"',
    async (member) => {
      await refuse(rs3072.kid, 'RS256', without(rs3072.publicJwk, member));
    },
  );

  it.each(['kty', 'kid', 'alg', 'use', 'crv', 'x', 'y'] as const)(
    'refuses an EC JWK without "%s"',
    async (member) => {
      await refuse(es256.kid, 'ES256', without(es256.publicJwk, member));
    },
  );
});

describe('N5: a member that is not a JSON string is refused', () => {
  const rsaMembers = ['kty', 'kid', 'alg', 'use', 'n', 'e'] as const;
  const ecMembers = ['kty', 'kid', 'alg', 'use', 'crv', 'x', 'y'] as const;

  it.each(rsaMembers)('refuses an RSA JWK whose "%s" is JSON null', async (member) => {
    await refuse(rs3072.kid, 'RS256', { ...rs3072.publicJwk, [member]: null });
  });

  it.each(rsaMembers)(
    'refuses an RSA JWK whose "%s" is an array of the right value',
    async (member) => {
      await refuse(rs3072.kid, 'RS256', {
        ...rs3072.publicJwk,
        [member]: [rs3072.publicJwk[member]],
      });
    },
  );

  it.each(rsaMembers)('refuses an RSA JWK whose "%s" is an object', async (member) => {
    await refuse(rs3072.kid, 'RS256', {
      ...rs3072.publicJwk,
      [member]: { [rs3072.publicJwk[member]]: 1 },
    });
  });

  it.each(ecMembers)('refuses an EC JWK whose "%s" is JSON null', async (member) => {
    await refuse(es256.kid, 'ES256', { ...es256.publicJwk, [member]: null });
  });

  it.each(ecMembers)(
    'refuses an EC JWK whose "%s" is an array of the right value',
    async (member) => {
      await refuse(es256.kid, 'ES256', { ...es256.publicJwk, [member]: [es256.publicJwk[member]] });
    },
  );

  it.each(ecMembers)('refuses an EC JWK whose "%s" is an object', async (member) => {
    await refuse(es256.kid, 'ES256', {
      ...es256.publicJwk,
      [member]: { [es256.publicJwk[member]]: 1 },
    });
  });

  it('refuses e as the number 65537', async () => {
    await refuse(rs3072.kid, 'RS256', { ...rs3072.publicJwk, e: 65537 });
  });

  it('refuses x as a number', async () => {
    await refuse(es256.kid, 'ES256', { ...es256.publicJwk, x: 1 });
  });

  it('refuses y as a 43-digit number', async () => {
    const digits = '1234567890123456789012345678901234567890123';
    const raw = `RAW:${JSON.stringify(es256.publicJwk).replace(`"${es256.publicJwk.y}"`, digits)}`;
    await refuse(es256.kid, 'ES256', raw);
  });

  it('refuses n as true', async () => {
    await refuse(rs3072.kid, 'RS256', { ...rs3072.publicJwk, n: true });
  });

  it('refuses a numeric kid whose text equals the kid of the row', async () => {
    await refuse('12', 'RS256', { ...rs3072.publicJwk, kid: 12 });
  });

  it('refuses a boolean kid whose text equals the kid of the row', async () => {
    await refuse('true', 'RS256', { ...rs3072.publicJwk, kid: true });
  });

  it('refuses a kid array whose text equals the kid of the row', async () => {
    await refuse('["k12"]', 'RS256', { ...rs3072.publicJwk, kid: ['k12'] });
  });
});

describe('N6: a constant that is not the expected one is refused', () => {
  it('refuses kty of the other family', async () => {
    await refuse(rs3072.kid, 'RS256', { ...rs3072.publicJwk, kty: 'EC' });
  });

  it('refuses kty oct', async () => {
    await refuse(rs3072.kid, 'RS256', { ...rs3072.publicJwk, kty: 'oct' });
  });

  it('refuses kty rsa', async () => {
    await refuse(rs3072.kid, 'RS256', { ...rs3072.publicJwk, kty: 'rsa' });
  });

  it('refuses use enc', async () => {
    await refuse(rs3072.kid, 'RS256', { ...rs3072.publicJwk, use: 'enc' });
  });

  it('refuses an empty use', async () => {
    await refuse(rs3072.kid, 'RS256', { ...rs3072.publicJwk, use: '' });
  });

  it('refuses crv P-384', async () => {
    await refuse(es256.kid, 'ES256', { ...es256.publicJwk, crv: 'P-384' });
  });

  it('refuses crv secp256k1', async () => {
    await refuse(es256.kid, 'ES256', { ...es256.publicJwk, crv: 'secp256k1' });
  });

  it('refuses crv p-256', async () => {
    await refuse(es256.kid, 'ES256', { ...es256.publicJwk, crv: 'p-256' });
  });

  it('refuses e AQ', async () => {
    await refuse(rs3072.kid, 'RS256', { ...rs3072.publicJwk, e: 'AQ' });
  });

  it('refuses e Aw', async () => {
    await refuse(rs3072.kid, 'RS256', { ...rs3072.publicJwk, e: 'Aw' });
  });

  it('refuses an empty e', async () => {
    await refuse(rs3072.kid, 'RS256', { ...rs3072.publicJwk, e: '' });
  });

  it('refuses e AQAB==', async () => {
    await refuse(rs3072.kid, 'RS256', { ...rs3072.publicJwk, e: 'AQAB==' });
  });

  it('refuses alg PS256 on an RS256 row', async () => {
    await refuse(rs3072.kid, 'RS256', { ...rs3072.publicJwk, alg: 'PS256' });
  });

  it('refuses alg none on an RS256 row', async () => {
    await refuse(rs3072.kid, 'RS256', { ...rs3072.publicJwk, alg: 'none' });
  });

  it('refuses the kid of another row', async () => {
    await refuse(rs3072.kid, 'RS256', { ...rs3072.publicJwk, kid: rs2048.kid });
  });

  it('refuses a kid followed by a space', async () => {
    await refuse(rs3072.kid, 'RS256', { ...rs3072.publicJwk, kid: `${rs3072.kid} ` });
  });
});

describe('N7: a JWK of the other family is refused', () => {
  it('refuses an EC JWK with alg ES256 on an RS256 row', async () => {
    await refuse(es256.kid, 'RS256', es256.publicJwk);
  });

  it('refuses an EC JWK with alg RS256 on an RS256 row', async () => {
    await refuse(es256.kid, 'RS256', { ...es256.publicJwk, alg: 'RS256' });
  });

  it('refuses an RSA JWK with alg RS256 on an ES256 row', async () => {
    await refuse(rs3072.kid, 'ES256', rs3072.publicJwk);
  });

  it('refuses an RSA JWK with alg ES256 on an ES256 row', async () => {
    await refuse(rs3072.kid, 'ES256', { ...rs3072.publicJwk, alg: 'ES256' });
  });
});

describe('N8: n that is not a base64url modulus of 2048, 3072 or 4096 bits is refused', () => {
  const alphabet = (length: number) => 'A'.repeat(length);

  it('refuses an empty n', async () => {
    await refuse(rs3072.kid, 'RS256', { ...rs3072.publicJwk, n: '' });
  });

  it.each([341, 343, 511, 513, 682, 684, 171, 256])(
    'refuses n of %s characters',
    async (length) => {
      await refuse(rs3072.kid, 'RS256', { ...rs3072.publicJwk, n: alphabet(length) });
    },
  );

  it('refuses n that contains + and /', async () => {
    await refuse(rs3072.kid, 'RS256', {
      ...rs3072.publicJwk,
      n: `+/${rs3072.publicJwk.n.slice(2)}`,
    });
  });

  it('refuses n with a trailing =', async () => {
    await refuse(rs3072.kid, 'RS256', {
      ...rs3072.publicJwk,
      n: `${rs3072.publicJwk.n.slice(0, -1)}=`,
    });
  });

  it('refuses n preceded by a line feed', async () => {
    await refuse(rs3072.kid, 'RS256', { ...rs3072.publicJwk, n: `\n${rs3072.publicJwk.n}` });
  });

  it('refuses n followed by a line feed', async () => {
    await refuse(rs3072.kid, 'RS256', { ...rs3072.publicJwk, n: `${rs3072.publicJwk.n}\n` });
  });

  it('refuses n with a line feed in the middle', async () => {
    const n = rs2048.publicJwk.n;
    await refuse(rs2048.kid, 'RS256', {
      ...rs2048.publicJwk,
      n: `${n.slice(0, 171)}\n${n.slice(171)}`,
    });
  });

  it('refuses n of 342 characters that contains a non-ASCII character', async () => {
    await refuse(rs2048.kid, 'RS256', {
      ...rs2048.publicJwk,
      n: `é${rs2048.publicJwk.n.slice(1)}`,
    });
  });

  it('refuses n that is a serialized private JWK', async () => {
    await refuse(rs3072.kid, 'RS256', {
      ...rs3072.publicJwk,
      n: JSON.stringify(rs3072.privateJwk),
    });
  });

  it('refuses n that is a PEM header', async () => {
    await refuse(rs3072.kid, 'RS256', { ...rs3072.publicJwk, n: '-----BEGIN PRIVATE KEY-----' });
  });

  it('refuses n that is a SEC-04 envelope', async () => {
    await refuse(rs3072.kid, 'RS256', { ...rs3072.publicJwk, n: SEALED_RSA_V1 });
  });

  it('refuses n of 1 MiB', async () => {
    await refuse(rs3072.kid, 'RS256', { ...rs3072.publicJwk, n: alphabet(1024 * 1024) });
  });
});

describe('N9: x or y that is not a 43-character base64url coordinate is refused', () => {
  it.each(['x', 'y'] as const)('refuses an empty %s', async (member) => {
    await refuse(es256.kid, 'ES256', { ...es256.publicJwk, [member]: '' });
  });

  it.each(['x', 'y'] as const)('refuses %s of 42 characters', async (member) => {
    await refuse(es256.kid, 'ES256', {
      ...es256.publicJwk,
      [member]: es256.publicJwk[member].slice(1),
    });
  });

  it.each(['x', 'y'] as const)('refuses %s of 44 characters', async (member) => {
    await refuse(es256.kid, 'ES256', {
      ...es256.publicJwk,
      [member]: `${es256.publicJwk[member]}A`,
    });
  });

  it.each(['x', 'y'] as const)('refuses %s of 64 characters', async (member) => {
    await refuse(es256.kid, 'ES256', { ...es256.publicJwk, [member]: 'A'.repeat(64) });
  });

  it.each(['x', 'y'] as const)(
    'refuses %s that contains a standard base64 character',
    async (member) => {
      const coordinate = es256.publicJwk[member];
      const hostile = member === 'x' ? `+${coordinate.slice(1)}` : `/${coordinate.slice(1)}`;
      await refuse(es256.kid, 'ES256', { ...es256.publicJwk, [member]: hostile });
    },
  );

  it.each(['x', 'y'] as const)('refuses %s followed by a line feed', async (member) => {
    await refuse(es256.kid, 'ES256', {
      ...es256.publicJwk,
      [member]: `${es256.publicJwk[member]}\n`,
    });
  });
});

describe('N10: an algorithm outside the list is refused by the public JWK check', () => {
  it('refuses a PS256 row with a coherent RSA JWK after dropping the algorithm check', async () => {
    const client = new pg.Client({ connectionString: inject('databaseUrl') });
    await client.connect();
    try {
      await client.query('BEGIN');
      await client.query('ALTER TABLE signing_keys DROP CONSTRAINT signing_keys_algorithm_check');
      try {
        await client.query(
          `INSERT INTO signing_keys (id, kid, algorithm, public_jwk, private_key_encrypted)
           VALUES ($1, $2, 'PS256', $3::jsonb, $4)`,
          [
            newId(),
            rs3072.kid,
            JSON.stringify({ ...rs3072.publicJwk, alg: 'PS256' }),
            SEALED_RSA_V1,
          ],
        );
        throw new Error('the PS256 row was accepted');
      } catch (error) {
        expect(error).toMatchObject({ code: '23514', constraint: PUBLIC_JWK });
      }
    } finally {
      await client.query('ROLLBACK');
      await client.end();
    }
  });
});

describe('N11: every CHECK of the schema is accepted as an index expression', () => {
  it('creates an index on each CHECK expression inside a rolled-back transaction', async () => {
    const client = new pg.Client({ connectionString: inject('databaseUrl') });
    await client.connect();
    try {
      const checks = await client.query<{ conname: string; tbl: string; expr: string }>(
        `SELECT c.conname, c.conrelid::regclass::text AS tbl, pg_get_expr(c.conbin, c.conrelid) AS expr
         FROM pg_constraint c
         JOIN pg_namespace n ON n.oid = c.connamespace
         WHERE c.contype = 'c' AND n.nspname = 'public'
         ORDER BY c.conname`,
      );
      expect(checks.rows).toHaveLength(36);

      for (const check of checks.rows) {
        await client.query('BEGIN');
        try {
          await client.query(`CREATE INDEX zz_n11 ON ${check.tbl} ((${check.expr}))`);
        } catch (error) {
          throw new Error(
            `${check.conname} is not accepted as an index expression: ${String(error)}`,
            { cause: error },
          );
        } finally {
          await client.query('ROLLBACK');
        }
      }
    } finally {
      await client.end();
    }
  });
});
