import { and, desc, eq, lt, or, sql } from 'drizzle-orm';
import { describe, expect, it } from 'vitest';

import { auditLogs, newId } from '../../src/index.js';

import { auditLogValues, insertUser } from './support/fixtures.js';
import { useDatabase } from './support/harness.js';

// Finding X-2 of the Phase 0 security review. PostgreSQL keeps microseconds
// and a JavaScript Date keeps milliseconds: with `timestamptz`, a cursor built
// from a row no longer compares equal to that row, and keyset pagination on
// (created_at, id) skips every other row written in the same millisecond.

const db = useDatabase();

interface Cursor {
  createdAt: Date;
  id: string;
}

/** What an API does with a cursor: serialise it in a response, read it back from a request. */
function throughTheClient(cursor: Cursor): Cursor {
  const received = JSON.parse(JSON.stringify(cursor)) as { createdAt: string; id: string };
  return { createdAt: new Date(received.createdAt), id: received.id };
}

async function listByPagesOf(size: number): Promise<string[]> {
  const listed: string[] = [];
  let cursor: Cursor | undefined;

  for (;;) {
    const page: Cursor[] = await db
      .select({ createdAt: auditLogs.createdAt, id: auditLogs.id })
      .from(auditLogs)
      .where(
        cursor === undefined
          ? undefined
          : or(
              lt(auditLogs.createdAt, cursor.createdAt),
              and(eq(auditLogs.createdAt, cursor.createdAt), lt(auditLogs.id, cursor.id)),
            ),
      )
      .orderBy(desc(auditLogs.createdAt), desc(auditLogs.id))
      .limit(size);

    const last = page.at(-1);
    if (last === undefined) {
      return listed;
    }
    listed.push(...page.map((row) => row.id));
    cursor = throughTheClient(last);
  }
}

async function listInOneQuery(): Promise<string[]> {
  const rows = await db
    .select({ id: auditLogs.id })
    .from(auditLogs)
    .orderBy(desc(auditLogs.createdAt), desc(auditLogs.id));
  return rows.map((row) => row.id);
}

describe('keyset pagination on (created_at, id)', () => {
  it('lists every event written by one transaction, which all carry the same now()', async () => {
    await db.transaction(async (tx) => {
      for (const eventType of ['a', 'b', 'c', 'd', 'e']) {
        await tx.insert(auditLogs).values(auditLogValues({ eventType }));
      }
    });

    const everything = await listInOneQuery();
    expect(everything).toHaveLength(5);
    await expect(listByPagesOf(2)).resolves.toEqual(everything);
  });

  // The same scenario without depending on the clock: now() has a 1 in 1000
  // chance of falling on a whole millisecond.
  it('lists every event whose date was written with microseconds', async () => {
    for (const microseconds of ['123456', '123456', '123456', '123999', '124001']) {
      await db.execute(sql`
        INSERT INTO audit_logs (id, event_type, outcome, request_id, created_at)
        VALUES (${newId()}, 'auth.login_success', 'success', ${newId()},
          ${`2026-03-01T10:00:00.${microseconds}Z`}::timestamptz)
      `);
    }

    const everything = await listInOneQuery();
    expect(everything).toHaveLength(5);
    await expect(listByPagesOf(2)).resolves.toEqual(everything);
    await expect(listByPagesOf(1)).resolves.toEqual(everything);
  });
});

describe('timestamp columns', () => {
  it('all have millisecond precision', async () => {
    const result = await db.execute(sql`
      SELECT table_name || '.' || column_name AS "column"
      FROM information_schema.columns
      WHERE table_schema = 'public'
        AND (data_type <> 'timestamp with time zone' OR datetime_precision <> 3)
        AND (data_type LIKE 'timestamp%' OR data_type LIKE 'time %' OR data_type = 'date')
    `);

    expect(result.rows).toEqual([]);
  });

  it('store a value that a Date reads back and finds again', async () => {
    const user = await insertUser(db);

    const found = await db.query.users.findFirst({
      where: (users, { eq: equals }) => equals(users.createdAt, user.createdAt),
    });

    expect(found?.id).toBe(user.id);
  });

  // PostgreSQL rounds to the nearest millisecond, it does not truncate: a
  // stored date can be up to half a millisecond later than the instant it
  // was written.
  it('round a microsecond value to the nearest millisecond', async () => {
    await db.execute(sql`
      INSERT INTO audit_logs (id, event_type, outcome, request_id, created_at)
      VALUES
        (${newId()}, 'down', 'success', 'r', '2026-03-01T10:00:00.123499Z'),
        (${newId()}, 'up', 'success', 'r', '2026-03-01T10:00:00.123500Z')
    `);

    await expect(
      db
        .select({ eventType: auditLogs.eventType, createdAt: auditLogs.createdAt })
        .from(auditLogs)
        .orderBy(auditLogs.eventType),
    ).resolves.toEqual([
      { eventType: 'down', createdAt: new Date('2026-03-01T10:00:00.123Z') },
      { eventType: 'up', createdAt: new Date('2026-03-01T10:00:00.124Z') },
    ]);
  });
});
