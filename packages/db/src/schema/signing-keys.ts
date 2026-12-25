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

export type PublicJwk = Record<string, unknown>;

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
    check('signing_keys_status_check', isOneOf(table.status, SIGNING_KEY_STATUSES)),
  ],
);

export type SigningKey = typeof signingKeys.$inferSelect;
export type NewSigningKey = typeof signingKeys.$inferInsert;
