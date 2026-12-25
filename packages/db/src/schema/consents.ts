import { sql } from 'drizzle-orm';
import { check, index, pgTable, text, unique, uuid } from 'drizzle-orm/pg-core';

import { hasNoNullElement, primaryId, timestamptz } from './columns.js';
import { oauthClients } from './oauth-clients.js';
import { users } from './users.js';

// Specification 5.2, table 7.
export const consents = pgTable(
  'consents',
  {
    id: primaryId(),
    userId: uuid('user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    clientId: uuid('client_id')
      .notNull()
      .references(() => oauthClients.id, { onDelete: 'cascade' }),
    scopes: text('scopes').array().notNull(),
    grantedAt: timestamptz('granted_at').notNull().defaultNow(),
    updatedAt: timestamptz('updated_at').notNull().defaultNow(),
    revokedAt: timestamptz('revoked_at'),
  },
  (table) => [
    unique('consents_user_id_client_id_unique').on(table.userId, table.clientId),
    index('consents_user_active_idx')
      .on(table.userId)
      .where(sql`${table.revokedAt} IS NULL`),
    check('consents_scopes_check', sql`cardinality(${table.scopes}) >= 1`),
    check('consents_scopes_no_null_check', hasNoNullElement(table.scopes)),
  ],
);

export type Consent = typeof consents.$inferSelect;
export type NewConsent = typeof consents.$inferInsert;
