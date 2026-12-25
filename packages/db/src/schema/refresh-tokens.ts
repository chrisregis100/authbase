import { sql } from 'drizzle-orm';
import { check, index, pgTable, text, unique, uuid } from 'drizzle-orm/pg-core';
import type { AnyPgColumn } from 'drizzle-orm/pg-core';

import { isOneOf, isSha256Hex, primaryId, timestamptz } from './columns.js';
import { oauthClients } from './oauth-clients.js';
import { sessions } from './sessions.js';
import { users } from './users.js';

export const REFRESH_TOKEN_REVOKED_REASONS = [
  'logout',
  'reuse_detected',
  'user_consent_revoked',
  'password_reset',
  'admin_revoked',
  'client_revoked',
] as const;
export type RefreshTokenRevokedReason = (typeof REFRESH_TOKEN_REVOKED_REASONS)[number];

// Specification 5.2, table 6.
export const refreshTokens = pgTable(
  'refresh_tokens',
  {
    id: primaryId(),
    tokenHash: text('token_hash').notNull(),
    familyId: uuid('family_id').notNull(),
    parentTokenId: uuid('parent_token_id').references((): AnyPgColumn => refreshTokens.id, {
      onDelete: 'set null',
    }),
    clientId: uuid('client_id')
      .notNull()
      .references(() => oauthClients.id, { onDelete: 'cascade' }),
    userId: uuid('user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    sessionId: uuid('session_id').references(() => sessions.id, { onDelete: 'set null' }),
    scope: text('scope').notNull(),
    expiresAt: timestamptz('expires_at').notNull(),
    rotatedAt: timestamptz('rotated_at'),
    revokedAt: timestamptz('revoked_at'),
    revokedReason: text('revoked_reason', { enum: REFRESH_TOKEN_REVOKED_REASONS }),
    createdAt: timestamptz('created_at').notNull().defaultNow(),
  },
  (table) => [
    unique('refresh_tokens_token_hash_unique').on(table.tokenHash),
    index('refresh_tokens_family_idx').on(table.familyId),
    index('refresh_tokens_user_client_active_idx')
      .on(table.userId, table.clientId)
      .where(sql`${table.revokedAt} IS NULL`),
    index('refresh_tokens_session_idx')
      .on(table.sessionId)
      .where(sql`${table.revokedAt} IS NULL`),
    check('refresh_tokens_token_hash_check', isSha256Hex(table.tokenHash)),
    // Not written as a CHECK in 5.2, which only lists the six values:
    // added under the 5.1 rule that every enumeration carries an explicit CHECK.
    check(
      'refresh_tokens_revoked_reason_check',
      isOneOf(table.revokedReason, REFRESH_TOKEN_REVOKED_REASONS),
    ),
  ],
);

export type RefreshToken = typeof refreshTokens.$inferSelect;
export type NewRefreshToken = typeof refreshTokens.$inferInsert;
