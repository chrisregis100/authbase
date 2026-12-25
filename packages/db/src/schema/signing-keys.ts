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
    // The column is compared to the public JWK rebuilt from the row: an extra
    // member, a missing one, a value that is not a JSON string, or a constant
    // that differs is refused. `IS TRUE`: a CHECK accepts NULL, which a JSON
    // null member would produce. `ELSE false`: an algorithm added without its
    // branch is refused. `jsonb_object` is IMMUTABLE; `jsonb_build_object` is not.
    check(
      'signing_keys_public_jwk_check',
      sql`(CASE ${table.algorithm} WHEN 'RS256' THEN ${table.publicJwk} = jsonb_object(ARRAY['kty', 'RSA', 'kid', ${table.kid}, 'alg', 'RS256', 'use', 'sig', 'n', ${table.publicJwk}->>'n', 'e', 'AQAB']) AND (${table.publicJwk}->>'n') ~ '^[A-Za-z0-9_-]+$' AND length(${table.publicJwk}->>'n') IN (342, 512, 683) WHEN 'ES256' THEN ${table.publicJwk} = jsonb_object(ARRAY['kty', 'EC', 'kid', ${table.kid}, 'alg', 'ES256', 'use', 'sig', 'crv', 'P-256', 'x', ${table.publicJwk}->>'x', 'y', ${table.publicJwk}->>'y']) AND (${table.publicJwk}->>'x') ~ '^[A-Za-z0-9_-]{43}$' AND (${table.publicJwk}->>'y') ~ '^[A-Za-z0-9_-]{43}$' ELSE false END) IS TRUE`,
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
