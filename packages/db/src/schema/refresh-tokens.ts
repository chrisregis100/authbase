import { sql } from 'drizzle-orm';
import { check, index, pgTable, text, unique, uuid } from 'drizzle-orm/pg-core';
import type { AnyPgColumn } from 'drizzle-orm/pg-core';

import { isOneOf, isSha256Hex, primaryId, timestamptz } from './columns.js';
import { oauthClients } from './oauth-clients.js';
import { sessions } from './sessions.js';
import { users } from './users.js';

export const REFRESH_TOKEN_REVOKED_REASONS = [
  /** Sign-out: `FR-AUTH-09`, `/oauth/logout`. */
  'logout',
  /** Session revoked from the account pages: `FR-ACCT-02`. */
  'session_revoked',
  /** A refresh token that was already rotated is presented again. */
  'reuse_detected',
  /** An authorization code is presented a second time. */
  'code_reuse_detected',
  /** Consent revoked by the user: `FR-ACCT-03`. */
  'user_consent_revoked',
  /** Password reset: `FR-AUTH-07`. */
  'password_reset',
  /** Password changed while signed in: `FR-AUTH-08`. */
  'password_changed',
  /** Administrative action: `FR-ADM-04`, account suspension. */
  'admin_revoked',
  /** Revocation requested by the client on `/oauth/revoke` (RFC 7009). */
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
    // Not written as a CHECK in 5.2, which only lists values:
    // added under the 5.1 rule that every enumeration carries an explicit CHECK.
    check(
      'refresh_tokens_revoked_reason_check',
      isOneOf(table.revokedReason, REFRESH_TOKEN_REVOKED_REASONS),
    ),
    // A revoked token always says why, and a reason is never left on a live token.
    check(
      'refresh_tokens_revoked_at_revoked_reason_check',
      sql`(${table.revokedAt} IS NULL) = (${table.revokedReason} IS NULL)`,
    ),
  ],
);

export type RefreshToken = typeof refreshTokens.$inferSelect;
export type NewRefreshToken = typeof refreshTokens.$inferInsert;
