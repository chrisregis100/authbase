import { sql } from 'drizzle-orm';
import {
  bigint,
  check,
  index,
  integer,
  pgTable,
  text,
  uniqueIndex,
  uuid,
} from 'drizzle-orm/pg-core';

import { bytea, isOneOf, primaryId, timestamptz } from './columns.js';
import { users } from './users.js';

export const MFA_FACTOR_TYPES = ['totp', 'recovery_codes', 'webauthn'] as const;
export type MfaFactorType = (typeof MFA_FACTOR_TYPES)[number];

// Specification 5.2, table 10.
export const mfaFactors = pgTable(
  'mfa_factors',
  {
    id: primaryId(),
    userId: uuid('user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    type: text('type', { enum: MFA_FACTOR_TYPES }).notNull(),
    label: text('label').notNull().default('Authenticator'),
    secretEncrypted: text('secret_encrypted'),
    encryptionKeyVersion: integer('encryption_key_version'),
    credentialId: text('credential_id'),
    publicKey: bytea('public_key'),
    signCount: bigint('sign_count', { mode: 'number' }),
    verifiedAt: timestamptz('verified_at'),
    lastUsedAt: timestamptz('last_used_at'),
    disabledAt: timestamptz('disabled_at'),
    createdAt: timestamptz('created_at').notNull().defaultNow(),
  },
  (table) => [
    index('mfa_factors_user_active_idx')
      .on(table.userId, table.type)
      .where(sql`${table.disabledAt} IS NULL AND ${table.verifiedAt} IS NOT NULL`),
    uniqueIndex('mfa_factors_webauthn_cred_uidx')
      .on(table.credentialId)
      .where(sql`${table.credentialId} IS NOT NULL`),
    check('mfa_factors_type_check', isOneOf(table.type, MFA_FACTOR_TYPES)),
  ],
);

export type MfaFactor = typeof mfaFactors.$inferSelect;
export type NewMfaFactor = typeof mfaFactors.$inferInsert;
