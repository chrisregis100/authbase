import { sql } from 'drizzle-orm';
import { describe, expect, it } from 'vitest';

import { authorizationCodes, newId, refreshTokens, sessions } from '../../src/index.js';

import {
  authorizationCodeValues,
  insertAuditLog,
  insertAuthorizationCode,
  insertClient,
  insertConsent,
  insertMfaFactor,
  insertRefreshToken,
  insertSession,
  insertUser,
  insertVerificationToken,
  refreshTokenValues,
  sessionValues,
} from './support/fixtures.js';
import { expectViolation, useDatabase } from './support/harness.js';

const db = useDatabase();

interface RowRef {
  table: string;
  id: string;
}

type Outcome = 'row deleted' | 'reference set to NULL' | 'reference kept';

async function deleteRow(row: RowRef): Promise<void> {
  await db.execute(sql`DELETE FROM ${sql.identifier(row.table)} WHERE id = ${row.id}`);
}

async function outcomeFor(child: RowRef, column: string): Promise<Outcome> {
  const result = await db.execute<{ reference: string | null }>(
    sql`SELECT ${sql.identifier(column)} AS reference FROM ${sql.identifier(child.table)} WHERE id = ${child.id}`,
  );
  const [row] = result.rows;
  if (row === undefined) {
    return 'row deleted';
  }
  return row.reference === null ? 'reference set to NULL' : 'reference kept';
}

async function countRows(table: string): Promise<number> {
  const result = await db.execute<{ count: number }>(
    sql`SELECT count(*)::int AS count FROM ${sql.identifier(table)}`,
  );
  return result.rows[0]?.count ?? 0;
}

interface ForeignKeyCase {
  foreignKey: string;
  onDelete: Outcome;
  /**
   * Inserts a child row whose other parents are unrelated to the deleted
   * parent, so that only the foreign key under test can produce the outcome.
   */
  arrange: () => Promise<{ parent: RowRef; child: RowRef }>;
}

const user = (id: string): RowRef => ({ table: 'users', id });
const client = (id: string): RowRef => ({ table: 'oauth_clients', id });
const session = (id: string): RowRef => ({ table: 'sessions', id });

async function insertUserWithSession() {
  const owner = await insertUser(db);
  return { user: owner, session: await insertSession(db, owner.id) };
}

const FOREIGN_KEYS: ForeignKeyCase[] = [
  {
    foreignKey: 'sessions.user_id',
    onDelete: 'row deleted',
    arrange: async () => {
      const parent = await insertUser(db);
      const child = await insertSession(db, parent.id);
      return { parent: user(parent.id), child: session(child.id) };
    },
  },
  {
    foreignKey: 'verification_tokens.user_id',
    onDelete: 'row deleted',
    arrange: async () => {
      const parent = await insertUser(db);
      const child = await insertVerificationToken(db, parent.id);
      return { parent: user(parent.id), child: { table: 'verification_tokens', id: child.id } };
    },
  },
  {
    foreignKey: 'oauth_clients.created_by',
    onDelete: 'reference set to NULL',
    arrange: async () => {
      const parent = await insertUser(db, { role: 'admin' });
      const child = await insertClient(db, { createdBy: parent.id });
      return { parent: user(parent.id), child: client(child.id) };
    },
  },
  {
    foreignKey: 'authorization_codes.client_id',
    onDelete: 'row deleted',
    arrange: async () => {
      const parent = await insertClient(db);
      const other = await insertUserWithSession();
      const child = await insertAuthorizationCode(db, {
        clientId: parent.id,
        userId: other.user.id,
        sessionId: other.session.id,
      });
      return { parent: client(parent.id), child: { table: 'authorization_codes', id: child.id } };
    },
  },
  {
    foreignKey: 'authorization_codes.user_id',
    onDelete: 'row deleted',
    arrange: async () => {
      const parent = await insertUser(db);
      const other = await insertUserWithSession();
      const child = await insertAuthorizationCode(db, {
        clientId: (await insertClient(db)).id,
        userId: parent.id,
        sessionId: other.session.id,
      });
      return { parent: user(parent.id), child: { table: 'authorization_codes', id: child.id } };
    },
  },
  {
    foreignKey: 'authorization_codes.session_id',
    onDelete: 'row deleted',
    arrange: async () => {
      const owner = await insertUserWithSession();
      const child = await insertAuthorizationCode(db, {
        clientId: (await insertClient(db)).id,
        userId: owner.user.id,
        sessionId: owner.session.id,
      });
      return {
        parent: session(owner.session.id),
        child: { table: 'authorization_codes', id: child.id },
      };
    },
  },
  {
    foreignKey: 'refresh_tokens.parent_token_id',
    onDelete: 'reference set to NULL',
    arrange: async () => {
      const parents = { clientId: (await insertClient(db)).id, userId: (await insertUser(db)).id };
      const parent = await insertRefreshToken(db, parents);
      const child = await insertRefreshToken(db, parents, {
        parentTokenId: parent.id,
        familyId: parent.familyId,
      });
      return {
        parent: { table: 'refresh_tokens', id: parent.id },
        child: { table: 'refresh_tokens', id: child.id },
      };
    },
  },
  {
    foreignKey: 'refresh_tokens.client_id',
    onDelete: 'row deleted',
    arrange: async () => {
      const parent = await insertClient(db);
      const child = await insertRefreshToken(db, {
        clientId: parent.id,
        userId: (await insertUser(db)).id,
      });
      return { parent: client(parent.id), child: { table: 'refresh_tokens', id: child.id } };
    },
  },
  {
    foreignKey: 'refresh_tokens.user_id',
    onDelete: 'row deleted',
    arrange: async () => {
      const parent = await insertUser(db);
      const child = await insertRefreshToken(db, {
        clientId: (await insertClient(db)).id,
        userId: parent.id,
      });
      return { parent: user(parent.id), child: { table: 'refresh_tokens', id: child.id } };
    },
  },
  {
    foreignKey: 'refresh_tokens.session_id',
    onDelete: 'reference set to NULL',
    arrange: async () => {
      const owner = await insertUserWithSession();
      const child = await insertRefreshToken(
        db,
        { clientId: (await insertClient(db)).id, userId: owner.user.id },
        { sessionId: owner.session.id },
      );
      return {
        parent: session(owner.session.id),
        child: { table: 'refresh_tokens', id: child.id },
      };
    },
  },
  {
    foreignKey: 'consents.user_id',
    onDelete: 'row deleted',
    arrange: async () => {
      const parent = await insertUser(db);
      const child = await insertConsent(db, {
        userId: parent.id,
        clientId: (await insertClient(db)).id,
      });
      return { parent: user(parent.id), child: { table: 'consents', id: child.id } };
    },
  },
  {
    foreignKey: 'consents.client_id',
    onDelete: 'row deleted',
    arrange: async () => {
      const parent = await insertClient(db);
      const child = await insertConsent(db, {
        userId: (await insertUser(db)).id,
        clientId: parent.id,
      });
      return { parent: client(parent.id), child: { table: 'consents', id: child.id } };
    },
  },
  {
    foreignKey: 'audit_logs.actor_user_id',
    onDelete: 'reference set to NULL',
    arrange: async () => {
      const parent = await insertUser(db);
      const child = await insertAuditLog(db, { actorUserId: parent.id });
      return { parent: user(parent.id), child: { table: 'audit_logs', id: child.id } };
    },
  },
  {
    foreignKey: 'audit_logs.target_user_id',
    onDelete: 'reference set to NULL',
    arrange: async () => {
      const parent = await insertUser(db);
      const child = await insertAuditLog(db, { targetUserId: parent.id });
      return { parent: user(parent.id), child: { table: 'audit_logs', id: child.id } };
    },
  },
  {
    foreignKey: 'audit_logs.client_id',
    onDelete: 'reference set to NULL',
    arrange: async () => {
      const parent = await insertClient(db);
      const child = await insertAuditLog(db, { clientId: parent.id });
      return { parent: client(parent.id), child: { table: 'audit_logs', id: child.id } };
    },
  },
  {
    foreignKey: 'audit_logs.session_id',
    onDelete: 'reference set to NULL',
    arrange: async () => {
      const owner = await insertUserWithSession();
      const child = await insertAuditLog(db, { sessionId: owner.session.id });
      return { parent: session(owner.session.id), child: { table: 'audit_logs', id: child.id } };
    },
  },
  {
    foreignKey: 'mfa_factors.user_id',
    onDelete: 'row deleted',
    arrange: async () => {
      const parent = await insertUser(db);
      const child = await insertMfaFactor(db, parent.id);
      return { parent: user(parent.id), child: { table: 'mfa_factors', id: child.id } };
    },
  },
];

describe('ON DELETE behaviour of each foreign key', () => {
  it('covers every foreign key of the schema', async () => {
    const result = await db.execute<{ foreign_key: string }>(sql`
      SELECT c.conrelid::regclass::text || '.' || a.attname AS foreign_key
      FROM pg_constraint c
      JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = c.conkey[1]
      WHERE c.contype = 'f' AND c.connamespace = 'public'::regnamespace
    `);

    expect(result.rows.map((row) => row.foreign_key).toSorted()).toEqual(
      FOREIGN_KEYS.map((foreignKey) => foreignKey.foreignKey).toSorted(),
    );
  });

  it.each(FOREIGN_KEYS)(
    '$foreignKey: deleting the parent leaves "$onDelete"',
    async ({ foreignKey, onDelete, arrange }) => {
      const { parent, child } = await arrange();
      const column = foreignKey.slice(foreignKey.indexOf('.') + 1);
      expect(await outcomeFor(child, column)).toBe('reference kept');

      await deleteRow(parent);

      expect(await outcomeFor(child, column)).toBe(onDelete);
    },
  );
});

describe('referential integrity', () => {
  it('refuses a child row whose parent does not exist', async () => {
    const owner = await insertUserWithSession();
    const registered = await insertClient(db);

    await expectViolation(
      db.insert(sessions).values(sessionValues(newId())),
      'foreignKey',
      'sessions_user_id_users_id_fk',
    );
    await expectViolation(
      db.insert(authorizationCodes).values(
        authorizationCodeValues({
          clientId: newId(),
          userId: owner.user.id,
          sessionId: owner.session.id,
        }),
      ),
      'foreignKey',
      'authorization_codes_client_id_oauth_clients_id_fk',
    );
    await expectViolation(
      db
        .insert(refreshTokens)
        .values(
          refreshTokenValues(
            { clientId: registered.id, userId: owner.user.id },
            { parentTokenId: newId() },
          ),
        ),
      'foreignKey',
      'refresh_tokens_parent_token_id_refresh_tokens_id_fk',
    );
  });

  it('deletes a whole account in one statement and keeps its audit trail', async () => {
    const owner = await insertUserWithSession();
    const admin = await insertUser(db, { role: 'admin' });
    const registered = await insertClient(db, { createdBy: admin.id });
    const parents = { clientId: registered.id, userId: owner.user.id };

    await insertVerificationToken(db, owner.user.id);
    await insertAuthorizationCode(db, { ...parents, sessionId: owner.session.id });
    const first = await insertRefreshToken(db, parents, { sessionId: owner.session.id });
    await insertRefreshToken(db, parents, {
      sessionId: owner.session.id,
      familyId: first.familyId,
      parentTokenId: first.id,
    });
    await insertConsent(db, parents);
    await insertMfaFactor(db, owner.user.id);
    const log = await insertAuditLog(db, {
      actorUserId: admin.id,
      targetUserId: owner.user.id,
      clientId: registered.id,
      sessionId: owner.session.id,
      eventType: 'session.revoked',
      metadata: { scope: 'all' },
    });

    await deleteRow(user(owner.user.id));

    for (const table of [
      'sessions',
      'verification_tokens',
      'authorization_codes',
      'refresh_tokens',
      'consents',
      'mfa_factors',
    ]) {
      expect(await countRows(table), table).toBe(0);
    }
    expect(await countRows('oauth_clients')).toBe(1);
    expect(await countRows('users')).toBe(1);

    const remaining = await db.query.auditLogs.findFirst();
    expect(remaining).toEqual({
      ...log,
      targetUserId: null,
      sessionId: null,
    });
  });
});
