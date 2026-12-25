import { randomBytes } from 'node:crypto';

import { eq, sql } from 'drizzle-orm';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { auditLogs, newId, oauthClients, sessions, users } from '../../src/index.js';
import type { DatabaseExecutor, DatabaseTransaction } from '../../src/index.js';

import {
  auditLogValues,
  insertAuditLog,
  insertClient,
  insertSession,
  insertUser,
  publicClientId,
} from './support/fixtures.js';
import { expectAppendOnlyViolation, expectViolation, useDatabase } from './support/harness.js';

const db = useDatabase();

// Section 5.2 recommends that the production application role holds only
// INSERT and SELECT on audit_logs. This role reproduces that setup.
const appRole = sql.identifier(`authbase_app_test_${randomBytes(4).toString('hex')}`);

beforeAll(async () => {
  await db.execute(sql`CREATE ROLE ${appRole} NOLOGIN`);
  await db.execute(sql`GRANT USAGE ON SCHEMA public TO ${appRole}`);
  await db.execute(
    sql`GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO ${appRole}`,
  );
  await db.execute(sql`REVOKE UPDATE, DELETE ON audit_logs FROM ${appRole}`);
});

afterAll(async () => {
  await db.execute(sql`DROP OWNED BY ${appRole}`);
  await db.execute(sql`DROP ROLE ${appRole}`);
});

function asAppRole<Result>(run: (tx: DatabaseTransaction) => Promise<Result>): Promise<Result> {
  return db.transaction(async (tx) => {
    await tx.execute(sql`SET LOCAL ROLE ${appRole}`);
    return run(tx);
  });
}

describe('audit_logs append-only trigger', () => {
  it('accepts an insert', async () => {
    await expect(insertAuditLog(db, { eventType: 'auth.login_success' })).resolves.toMatchObject({
      eventType: 'auth.login_success',
      outcome: 'success',
    });
    await expect(db.$count(auditLogs)).resolves.toBe(1);
  });

  it('rejects an update with a clear error', async () => {
    const log = await insertAuditLog(db);

    await expectAppendOnlyViolation(
      db.update(auditLogs).set({ outcome: 'failure' }).where(eq(auditLogs.id, log.id)),
      'UPDATE',
    );
    await expect(db.query.auditLogs.findFirst()).resolves.toEqual(log);
  });

  it('rejects a delete with a clear error', async () => {
    const log = await insertAuditLog(db);

    await expectAppendOnlyViolation(db.delete(auditLogs).where(eq(auditLogs.id, log.id)), 'DELETE');
    await expect(db.query.auditLogs.findFirst()).resolves.toEqual(log);
  });

  it('still allows TRUNCATE so the test harness can empty the table', async () => {
    await insertAuditLog(db);

    await db.execute(sql`TRUNCATE audit_logs`);

    await expect(db.$count(auditLogs)).resolves.toBe(0);
  });
});

describe('audit_logs under a role limited to INSERT and SELECT', () => {
  it('can append and read entries', async () => {
    const rows = await asAppRole(async (tx) => {
      await tx.insert(auditLogs).values(auditLogValues({ eventType: 'auth.logout' }));
      return tx.select({ eventType: auditLogs.eventType }).from(auditLogs);
    });

    expect(rows).toEqual([{ eventType: 'auth.logout' }]);
  });

  it('cannot update an entry', async () => {
    const log = await insertAuditLog(db);

    await expectViolation(
      asAppRole((tx) =>
        tx.update(auditLogs).set({ outcome: 'failure' }).where(eq(auditLogs.id, log.id)),
      ),
      'insufficientPrivilege',
    );
  });

  it('cannot delete an entry', async () => {
    const log = await insertAuditLog(db);

    await expectViolation(
      asAppRole((tx) => tx.delete(auditLogs).where(eq(auditLogs.id, log.id))),
      'insufficientPrivilege',
    );
  });

  it('leaves an entry untouched when its client, its session and its users are deleted', async () => {
    const { log, actor, target, session, client } = await insertEntryAboutStoredRows();
    const before = await storedEntry(db, log.id);

    await asAppRole(async (tx) => {
      await tx.delete(oauthClients).where(eq(oauthClients.id, client.id));
      await tx.delete(sessions).where(eq(sessions.id, session.id));
      await tx.delete(users).where(eq(users.id, target.id));
      await tx.delete(users).where(eq(users.id, actor.id));
    });

    await expect(db.$count(oauthClients)).resolves.toBe(0);
    await expect(db.$count(sessions)).resolves.toBe(0);
    await expect(db.$count(users)).resolves.toBe(0);
    await expect(storedEntry(db, log.id)).resolves.toEqual(before);
    await expect(db.query.auditLogs.findFirst()).resolves.toEqual(log);
  });
});

/** An entry in which every identifier column names a row that exists. */
async function insertEntryAboutStoredRows() {
  const actor = await insertUser(db, { role: 'admin' });
  const target = await insertUser(db);
  const session = await insertSession(db, target.id);
  const client = await insertClient(db, { createdBy: actor.id });
  const log = await insertAuditLog(db, {
    actorUserId: actor.id,
    targetUserId: target.id,
    clientId: client.clientId,
    sessionId: session.id,
    eventType: 'session.revoked',
    ipAddress: '203.0.113.7',
    userAgent: 'Mozilla/5.0',
    metadata: { scope: 'all' },
  });
  return { log, actor, target, session, client };
}

/**
 * The entry as PostgreSQL stores it, with the system columns that change
 * whenever a row version is written: an update that puts the same values back
 * would still be visible here.
 */
async function storedEntry(executor: DatabaseExecutor, id: string) {
  const result = await executor.execute(
    sql`SELECT xmin::text AS xmin, ctid::text AS ctid, to_jsonb(a) AS entry FROM audit_logs a WHERE a.id = ${id}`,
  );
  expect(result.rows).toHaveLength(1);
  return result.rows[0];
}

describe('audit_logs holds identifiers, not references', () => {
  it('has no foreign key', async () => {
    const result = await db.execute(sql`
      SELECT conname FROM pg_constraint
      WHERE contype = 'f' AND 'audit_logs'::regclass IN (conrelid, confrelid)
    `);

    expect(result.rows).toEqual([]);
  });

  it.each([
    ['the client', 'client', oauthClients],
    ['the session', 'session', sessions],
    ['the target account', 'target', users],
    ['the author', 'actor', users],
  ] as const)(
    'keeps an entry strictly identical when %s is deleted',
    async (_label, row, table) => {
      const rows = await insertEntryAboutStoredRows();
      const before = await storedEntry(db, rows.log.id);

      await expect(
        db.delete(table).where(eq(table.id, rows[row].id)).returning({ id: table.id }),
      ).resolves.toEqual([{ id: rows[row].id }]);

      await expect(storedEntry(db, rows.log.id)).resolves.toEqual(before);
      await expect(db.query.auditLogs.findFirst()).resolves.toEqual(rows.log);
    },
  );

  it('stores the public client_id, not the primary key of the client', async () => {
    const client = await insertClient(db);

    await expect(insertAuditLog(db, { clientId: client.clientId })).resolves.toMatchObject({
      clientId: client.clientId,
    });
  });

  // Whether an identifier must name a stored row is an application rule
  // (Phase 1), for instance not to log a client_id received from an
  // unauthenticated caller. The database accepts the entry.
  it('accepts identifiers that name no stored row', async () => {
    const identifiers = {
      actorUserId: newId(),
      targetUserId: newId(),
      clientId: publicClientId(),
      sessionId: newId(),
    };

    await expect(insertAuditLog(db, identifiers)).resolves.toMatchObject(identifiers);
  });
});
