import { sql } from 'drizzle-orm';
import { check, index, pgTable, text, unique, uuid } from 'drizzle-orm/pg-core';

import { isOneOf, isSha256Hex, primaryId, timestamptz } from './columns.js';
import { users } from './users.js';

export const VERIFICATION_TOKEN_TYPES = [
  'email_verification',
  'password_reset',
  'email_change',
] as const;
export type VerificationTokenType = (typeof VERIFICATION_TOKEN_TYPES)[number];

// Specification 5.2, table 3.
export const verificationTokens = pgTable(
  'verification_tokens',
  {
    id: primaryId(),
    userId: uuid('user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    type: text('type', { enum: VERIFICATION_TOKEN_TYPES }).notNull(),
    tokenHash: text('token_hash').notNull(),
    targetEmail: text('target_email'),
    expiresAt: timestamptz('expires_at').notNull(),
    consumedAt: timestamptz('consumed_at'),
    createdAt: timestamptz('created_at').notNull().defaultNow(),
  },
  (table) => [
    unique('verification_tokens_token_hash_unique').on(table.tokenHash),
    index('verification_tokens_user_type_idx')
      .on(table.userId, table.type)
      .where(sql`${table.consumedAt} IS NULL`),
    index('verification_tokens_expires_idx').on(table.expiresAt),
    check('verification_tokens_type_check', isOneOf(table.type, VERIFICATION_TOKEN_TYPES)),
    check('verification_tokens_token_hash_check', isSha256Hex(table.tokenHash)),
  ],
);

export type VerificationToken = typeof verificationTokens.$inferSelect;
export type NewVerificationToken = typeof verificationTokens.$inferInsert;
