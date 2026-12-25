import { randomBytes } from 'node:crypto';

import { eq, sql } from 'drizzle-orm';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { auditLogs, users } from '../../src/index.js';
import type { DatabaseTransaction } from '../../src/index.js';

import { auditLogValues, insertAuditLog, insertUser } from './support/fixtures.js';
import { expectViolation, useDatabase } from './support/harness.js';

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

  it('can still delete a referenced user: ON DELETE SET NULL runs as the table owner', async () => {
    const user = await insertUser(db);
    const log = await insertAuditLog(db, { actorUserId: user.id, targetUserId: user.id });

    await asAppRole((tx) => tx.delete(users).where(eq(users.id, user.id)));

    await expect(db.query.auditLogs.findFirst()).resolves.toEqual({
      ...log,
      actorUserId: null,
      targetUserId: null,
    });
  });
});
