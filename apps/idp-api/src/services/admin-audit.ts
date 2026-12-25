import {
  decodeCursor,
  encodeCursor,
  type AuditLogEntry,
  type ListAuditLogsQuery,
} from '@authbase/contracts';
import { auditLogs, type Database } from '@authbase/db';
import { and, desc, eq, gte, lt, lte, or } from 'drizzle-orm';

import { ApiRequestError } from '../http/api-error.js';

export async function listAdminAuditLogs(
  db: Database,
  query: ListAuditLogsQuery,
): Promise<{ items: AuditLogEntry[]; pageInfo: { nextCursor: string | null; hasMore: boolean } }> {
  const cursor = parseCursor(query.cursor);
  const filters = [];
  if (query.eventType !== undefined) {
    filters.push(eq(auditLogs.eventType, query.eventType));
  }
  if (query.actorUserId !== undefined) {
    filters.push(eq(auditLogs.actorUserId, query.actorUserId));
  }
  if (query.targetUserId !== undefined) {
    filters.push(eq(auditLogs.targetUserId, query.targetUserId));
  }
  if (query.clientId !== undefined) {
    filters.push(eq(auditLogs.clientId, query.clientId));
  }
  if (query.outcome !== undefined) {
    filters.push(eq(auditLogs.outcome, query.outcome));
  }
  if (query.from !== undefined) {
    filters.push(gte(auditLogs.createdAt, new Date(query.from)));
  }
  if (query.to !== undefined) {
    filters.push(lte(auditLogs.createdAt, new Date(query.to)));
  }
  if (cursor !== undefined) {
    filters.push(
      or(
        lt(auditLogs.createdAt, cursor.createdAt),
        and(eq(auditLogs.createdAt, cursor.createdAt), lt(auditLogs.id, cursor.id)),
      ),
    );
  }

  const rows = await db
    .select()
    .from(auditLogs)
    .where(filters.length > 0 ? and(...filters) : undefined)
    .orderBy(desc(auditLogs.createdAt), desc(auditLogs.id))
    .limit(query.limit + 1);

  const hasMore = rows.length > query.limit;
  const page = hasMore ? rows.slice(0, query.limit) : rows;
  const last = page[page.length - 1];
  return {
    items: page.map((row) => ({
      id: row.id,
      eventType: row.eventType as AuditLogEntry['eventType'],
      outcome: row.outcome,
      actorUserId: row.actorUserId,
      targetUserId: row.targetUserId,
      clientId: row.clientId,
      sessionId: row.sessionId,
      ipAddress: row.ipAddress,
      userAgent: row.userAgent,
      requestId: row.requestId,
      metadata: row.metadata,
      createdAt: row.createdAt.toISOString(),
    })),
    pageInfo: {
      hasMore,
      nextCursor:
        hasMore && last !== undefined
          ? encodeCursor({ id: last.id, sortKey: last.createdAt.toISOString() })
          : null,
    },
  };
}

function parseCursor(cursor: string | undefined): { id: string; createdAt: Date } | undefined {
  if (cursor === undefined) {
    return undefined;
  }
  const payload = decodeCursor(cursor);
  if (payload === null) {
    throw new ApiRequestError('VALIDATION_ERROR', {
      details: { fieldErrors: { cursor: ['Le curseur de pagination est invalide.'] } },
    });
  }
  const createdAt = new Date(payload.sortKey);
  if (Number.isNaN(createdAt.getTime())) {
    throw new ApiRequestError('VALIDATION_ERROR', {
      details: { fieldErrors: { cursor: ['Le curseur de pagination est invalide.'] } },
    });
  }
  return { id: payload.id, createdAt };
}
