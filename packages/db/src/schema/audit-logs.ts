import { sql } from 'drizzle-orm';
import { check, index, inet, jsonb, pgTable, text, uuid } from 'drizzle-orm/pg-core';

import { isOneOf, primaryId, timestamptz } from './columns.js';

export const AUDIT_LOG_OUTCOMES = ['success', 'failure', 'denied'] as const;
export type AuditLogOutcome = (typeof AUDIT_LOG_OUTCOMES)[number];

// Specification 5.2, table 9. Append-only: rows are inserted and read, never
// updated or deleted by the application. Migration 0001 installs a
// BEFORE UPDATE OR DELETE trigger that raises even for the table owner.
// TRUNCATE is left available so test databases can empty the table.
//
// No foreign key leaves this table, on purpose. Any referential action would
// rewrite or block entries when an account, a client or a session is deleted,
// and PostgreSQL runs it with the rights of the table owner, so even a role
// limited to INSERT and SELECT would trigger it. The identifiers of deleted
// rows stay in the log.
export const auditLogs = pgTable(
  'audit_logs',
  {
    id: primaryId(),
    /** `users.id` of the author. */
    actorUserId: uuid('actor_user_id'),
    /** `users.id` of the account acted upon. */
    targetUserId: uuid('target_user_id'),
    /**
     * Public `client_id` (`ab_cli_...`) of a client registered when the event
     * occurred: `oauth_clients.client_id`, not `oauth_clients.id`.
     */
    clientId: text('client_id'),
    /** `sessions.id`. */
    sessionId: uuid('session_id'),
    eventType: text('event_type').notNull(),
    outcome: text('outcome', { enum: AUDIT_LOG_OUTCOMES }).notNull(),
    ipAddress: inet('ip_address'),
    userAgent: text('user_agent'),
    requestId: text('request_id').notNull(),
    metadata: jsonb('metadata')
      .$type<Record<string, unknown>>()
      .notNull()
      .default(sql`'{}'::jsonb`),
    createdAt: timestamptz('created_at').notNull().defaultNow(),
  },
  (table) => [
    // `.desc()` alone emits `DESC NULLS LAST`, an ordering that PostgreSQL cannot use
    // to serve a plain `ORDER BY ... DESC`. `.nullsFirst()` yields the default `DESC`.
    index('audit_logs_created_desc_idx').on(
      table.createdAt.desc().nullsFirst(),
      table.id.desc().nullsFirst(),
    ),
    index('audit_logs_actor_idx').on(table.actorUserId, table.createdAt.desc().nullsFirst()),
    index('audit_logs_target_idx').on(table.targetUserId, table.createdAt.desc().nullsFirst()),
    index('audit_logs_event_idx').on(table.eventType, table.createdAt.desc().nullsFirst()),
    index('audit_logs_client_idx').on(table.clientId, table.createdAt.desc().nullsFirst()),
    check('audit_logs_outcome_check', isOneOf(table.outcome, AUDIT_LOG_OUTCOMES)),
  ],
);

export type AuditLog = typeof auditLogs.$inferSelect;
export type NewAuditLog = typeof auditLogs.$inferInsert;
