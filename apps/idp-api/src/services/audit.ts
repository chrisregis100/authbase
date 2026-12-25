import {
  parseAuditMetadata,
  type AuditEventType,
  type AuditOutcome,
  type StorableAuditMetadata,
} from '@authbase/contracts';
import { auditLogs, newId, type DatabaseExecutor } from '@authbase/db';
import type { Logger } from 'pino';

export interface AuditContext {
  readonly ipAddress: string;
  readonly userAgent: string | undefined;
  readonly requestId: string;
}

export interface AuditWrite<Event extends AuditEventType> {
  readonly eventType: Event;
  readonly outcome: AuditOutcome;
  readonly metadata: unknown;
  readonly actorUserId?: string | null;
  readonly targetUserId?: string | null;
  readonly sessionId?: string | null;
  readonly clientId?: string | null;
}

/**
 * The only module that inserts into `audit_logs`. It stores the object returned
 * by `parseAuditMetadata`, never the caller's argument.
 */
export async function writeAuditLog<Event extends AuditEventType>(
  db: DatabaseExecutor,
  context: AuditContext,
  event: AuditWrite<Event>,
  logger: Logger,
): Promise<void> {
  let metadata: StorableAuditMetadata<Event>;
  try {
    metadata = parseAuditMetadata(event.eventType, event.metadata);
  } catch (error) {
    logger.error({ eventType: event.eventType }, 'audit metadata rejected');
    throw error;
  }

  if (containsRedaction(metadata)) {
    logger.warn({ eventType: event.eventType }, 'audit metadata redacted a server-owned field');
  }

  await db.insert(auditLogs).values({
    id: newId(),
    actorUserId: event.actorUserId ?? null,
    targetUserId: event.targetUserId ?? null,
    clientId: event.clientId ?? null,
    sessionId: event.sessionId ?? null,
    eventType: event.eventType,
    outcome: event.outcome,
    ipAddress: context.ipAddress,
    userAgent: truncateUserAgent(context.userAgent),
    requestId: context.requestId,
    metadata: metadata as Record<string, unknown>,
  });
}

function truncateUserAgent(userAgent: string | undefined): string | null {
  if (userAgent === undefined || userAgent.length === 0) {
    return null;
  }
  return userAgent.length <= 512 ? userAgent : userAgent.slice(0, 512);
}

function containsRedaction(value: unknown): boolean {
  if (typeof value === 'string') {
    return value.includes('[REDACTED]');
  }
  if (Array.isArray(value)) {
    return value.some((item) => containsRedaction(item));
  }
  if (typeof value === 'object' && value !== null) {
    return Object.values(value).some((item) => containsRedaction(item));
  }
  return false;
}
