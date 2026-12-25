import { sql } from 'drizzle-orm';
import {
  check,
  index,
  integer,
  jsonb,
  pgTable,
  text,
  unique,
  uniqueIndex,
} from 'drizzle-orm/pg-core';

import { isOneOf, primaryId, timestamptz } from './columns.js';

export const SIGNING_KEY_ALGORITHMS = ['RS256', 'ES256'] as const;
export type SigningKeyAlgorithm = (typeof SIGNING_KEY_ALGORITHMS)[number];

export const SIGNING_KEY_STATUSES = ['next', 'active', 'verify_only', 'revoked'] as const;
export type SigningKeyStatus = (typeof SIGNING_KEY_STATUSES)[number];

/**
 * Members that only a private or symmetric JWK carries. Typing them `never`
 * makes such a JWK unassignable to `public_jwk`: without it, structural typing
 * accepts a private JWK wherever a public one is expected, since it has every
 * member of the public one.
 */
interface NoPrivateJwkMembers {
  readonly d?: never;
  readonly p?: never;
  readonly q?: never;
  readonly dp?: never;
  readonly dq?: never;
  readonly qi?: never;
  readonly oth?: never;
  readonly k?: never;
}

export interface RsaPublicJwk extends NoPrivateJwkMembers {
  readonly kty: 'RSA';
  readonly kid: string;
  readonly alg: 'RS256';
  readonly use: 'sig';
  readonly n: string;
  readonly e: string;
}

export interface EcPublicJwk extends NoPrivateJwkMembers {
  readonly kty: 'EC';
  readonly kid: string;
  readonly alg: 'ES256';
  readonly use: 'sig';
  readonly crv: 'P-256';
  readonly x: string;
  readonly y: string;
}

/**
 * Value of `signing_keys.public_jwk`. Closed on purpose, with no index
 * signature: it has the members of `PublicSigningJwk` of `@authbase/crypto`,
 * whose values it accepts without this package depending on that one.
 */
export type PublicJwk = RsaPublicJwk | EcPublicJwk;

// Specification 5.2, table 8.
export const signingKeys = pgTable(
  'signing_keys',
  {
    id: primaryId(),
    kid: text('kid').notNull(),
    algorithm: text('algorithm', { enum: SIGNING_KEY_ALGORITHMS }).notNull().default('RS256'),
    publicJwk: jsonb('public_jwk').$type<PublicJwk>().notNull(),
    privateKeyEncrypted: text('private_key_encrypted').notNull(),
    encryptionKeyVersion: integer('encryption_key_version').notNull().default(1),
    status: text('status', { enum: SIGNING_KEY_STATUSES }).notNull().default('next'),
    activatedAt: timestamptz('activated_at'),
    expiresAt: timestamptz('expires_at'),
    revokedAt: timestamptz('revoked_at'),
    createdAt: timestamptz('created_at').notNull().defaultNow(),
  },
  (table) => [
    unique('signing_keys_kid_unique').on(table.kid),
    uniqueIndex('signing_keys_one_active_per_alg_uidx')
      .on(table.algorithm)
      .where(sql`${table.status} = 'active'`),
    index('signing_keys_status_idx').on(table.status),
    check('signing_keys_algorithm_check', isOneOf(table.algorithm, SIGNING_KEY_ALGORITHMS)),
    // An allowlist, not a denylist of private members: a denylist only looks at
    // the top-level keys of an object, so it accepts a private JWK stored as a
    // JSON string or inside an array. `IS NOT DISTINCT FROM` rather than `=`:
    // a missing member yields NULL, which `=` would let through.
    check(
      'signing_keys_public_jwk_check',
      sql`jsonb_typeof(${table.publicJwk}) = 'object' AND ${table.publicJwk} - ARRAY['kty','kid','alg','use','n','e','crv','x','y'] = '{}'::jsonb AND (${table.publicJwk}->>'kid') IS NOT DISTINCT FROM ${table.kid} AND (${table.publicJwk}->>'alg') IS NOT DISTINCT FROM ${table.algorithm}`,
    ),
    // `v<key version>:<iv>:<tag>:<ciphertext>` in unpadded base64url, with the
    // 12-byte IV and 16-byte tag of AES-256-GCM. The version of the envelope
    // must be the one in `encryption_key_version`, which a master key rotation
    // relies on to find the rows to re-encrypt.
    check(
      'signing_keys_private_key_encrypted_check',
      sql`${table.privateKeyEncrypted} ~ '^v[1-9][0-9]*:[A-Za-z0-9_-]{16}:[A-Za-z0-9_-]{22}:[A-Za-z0-9_-]+$' AND split_part(${table.privateKeyEncrypted}, ':', 1) = 'v' || ${table.encryptionKeyVersion}`,
    ),
    check('signing_keys_status_check', isOneOf(table.status, SIGNING_KEY_STATUSES)),
  ],
);

export type SigningKey = typeof signingKeys.$inferSelect;
export type NewSigningKey = typeof signingKeys.$inferInsert;
