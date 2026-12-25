import { sql } from 'drizzle-orm';
import { check, index, inet, jsonb, pgTable, text, unique, uuid } from 'drizzle-orm/pg-core';

import { isSha256Hex, primaryId, timestamptz } from './columns.js';
import { users } from './users.js';

// Specification 5.2, table 2.
export const sessions = pgTable(
  'sessions',
  {
    id: primaryId(),
    userId: uuid('user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    tokenHash: text('token_hash').notNull(),
    ipAddress: inet('ip_address'),
    userAgent: text('user_agent'),
    deviceLabel: text('device_label').notNull().default('Appareil inconnu'),
    amr: jsonb('amr')
      .$type<string[]>()
      .notNull()
      .default(sql`'["pwd"]'::jsonb`),
    authTime: timestamptz('auth_time').notNull().defaultNow(),
    lastActiveAt: timestamptz('last_active_at').notNull().defaultNow(),
    expiresAt: timestamptz('expires_at').notNull(),
    revokedAt: timestamptz('revoked_at'),
    createdAt: timestamptz('created_at').notNull().defaultNow(),
  },
  (table) => [
    unique('sessions_token_hash_unique').on(table.tokenHash),
    index('sessions_user_active_idx')
      .on(table.userId, table.expiresAt)
      .where(sql`${table.revokedAt} IS NULL`),
    index('sessions_expires_idx').on(table.expiresAt),
    check('sessions_token_hash_check', isSha256Hex(table.tokenHash)),
  ],
);

export type Session = typeof sessions.$inferSelect;
export type NewSession = typeof sessions.$inferInsert;
