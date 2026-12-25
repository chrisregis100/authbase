import { describe, expect, it } from 'vitest';
import { z } from 'zod';

import {
  CursorSchema,
  decodeCursor,
  encodeCursor,
  ListAuditLogsQuerySchema,
  ListClientsQuerySchema,
  PageInfoSchema,
  paginatedResponseSchema,
  PAGINATION_DEFAULT_LIMIT,
  PAGINATION_MAX_LIMIT,
  PaginationQuerySchema,
} from '../src/index.js';
import { USER_ID } from './fixtures.js';

function rawCursor(value: unknown): string {
  return Buffer.from(JSON.stringify(value)).toString('base64url');
}

describe('cursor pagination (specification, section 4.3)', () => {
  it('defaults limit to 25 and bounds it to 1..100', () => {
    expect(PAGINATION_DEFAULT_LIMIT).toBe(25);
    expect(PAGINATION_MAX_LIMIT).toBe(100);
    expect(PaginationQuerySchema.parse({})).toEqual({ limit: 25 });
    expect(PaginationQuerySchema.parse({ limit: '1' })).toEqual({ limit: 1 });
    expect(PaginationQuerySchema.parse({ limit: '100' })).toEqual({ limit: 100 });
    for (const limit of ['0', '101', '-1', '2.5', 'abc', '', '1e3', 'Infinity']) {
      expect(PaginationQuerySchema.safeParse({ limit }).success, limit).toBe(false);
    }
  });

  it('offers no offset or page parameter', () => {
    for (const key of ['offset', 'page', 'skip']) {
      expect(PaginationQuerySchema.safeParse({ [key]: '10' }).success, key).toBe(false);
      expect(ListClientsQuerySchema.safeParse({ [key]: '10' }).success, key).toBe(false);
      expect(ListAuditLogsQuerySchema.safeParse({ [key]: '10' }).success, key).toBe(false);
    }
  });

  it('round-trips a cursor, including non-ASCII sort keys', () => {
    for (const sortKey of ['2026-12-25T10:00:00.000Z', 'Démo — app ✓']) {
      const payload = { id: USER_ID, sortKey };
      const cursor = encodeCursor(payload);
      expect(CursorSchema.safeParse(cursor).success).toBe(true);
      expect(cursor).toBe(rawCursor(payload));
      expect(decodeCursor(cursor)).toEqual(payload);
    }
  });

  it.each([
    ['an empty string', ''],
    ['characters outside base64url', 'a+b/c='],
    ['bytes that are not JSON', Buffer.from('not json').toString('base64url')],
    ['invalid UTF-8', Buffer.from([0xff, 0xfe, 0xfd]).toString('base64url')],
    ['a JSON scalar', rawCursor(42)],
    ['a missing sortKey', rawCursor({ id: USER_ID })],
    ['an id that is not a UUIDv7', rawCursor({ id: '1 OR 1=1', sortKey: 'a' })],
    ['an unknown property', rawCursor({ id: USER_ID, sortKey: 'a', offset: 500 })],
    ['a sortKey that is not a string', rawCursor({ id: USER_ID, sortKey: { $gt: '' } })],
  ])('decodes %s to null', (_label, cursor) => {
    expect(decodeCursor(cursor)).toBeNull();
  });

  it('refuses to encode an invalid payload', () => {
    expect(() => encodeCursor({ id: 'not-a-uuid', sortKey: 'a' })).toThrow();
  });

  it('builds the standard page envelope', () => {
    const PageSchema = paginatedResponseSchema(z.object({ id: z.string() }));
    const page = { items: [{ id: 'a' }], pageInfo: { nextCursor: null, hasMore: false } };
    expect(PageSchema.parse(page)).toEqual(page);
    expect(PageSchema.safeParse({ items: [] }).success).toBe(false);
    expect(PageInfoSchema.safeParse({ nextCursor: 'abc', hasMore: true }).success).toBe(true);
    expect(PageInfoSchema.safeParse({ hasMore: true }).success).toBe(false);
  });
});

describe('list filters', () => {
  it('coerces and defaults the query of the client list', () => {
    expect(ListClientsQuerySchema.parse({ search: '  demo ' })).toEqual({
      limit: 25,
      search: 'demo',
    });
    expect(ListClientsQuerySchema.safeParse({ status: 'deleted' }).success).toBe(false);
    expect(ListClientsQuerySchema.safeParse({ search: 'a'.repeat(101) }).success).toBe(false);
  });

  it('validates the filters of the audit log', () => {
    const range = { from: '2026-12-01T00:00:00Z', to: '2026-12-25T00:00:00+01:00' };
    expect(ListAuditLogsQuerySchema.safeParse(range).success).toBe(true);
    expect(ListAuditLogsQuerySchema.safeParse({ from: range.to, to: range.from }).success).toBe(
      false,
    );
    expect(ListAuditLogsQuerySchema.safeParse({ from: '2026-12-01' }).success).toBe(false);
    expect(ListAuditLogsQuerySchema.safeParse({ eventType: 'auth.nope' }).success).toBe(false);
    expect(ListAuditLogsQuerySchema.safeParse({ outcome: 'ok' }).success).toBe(false);
    expect(ListAuditLogsQuerySchema.safeParse({ actorUserId: '42' }).success).toBe(false);
  });
});
