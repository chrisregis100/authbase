import { z } from 'zod';

import { UuidV7Schema } from './primitives.js';

export const PAGINATION_DEFAULT_LIMIT = 25;
export const PAGINATION_MAX_LIMIT = 100;

/** Opaque, base64url-encoded position in a paginated list. */
export const CursorSchema = z
  .string()
  .min(1)
  .max(1024)
  .regex(/^[A-Za-z0-9_-]+$/);

/** JSON document encoded by a cursor. `sortKey` is the value of the sort column for `id`. */
export const CursorPayloadSchema = z.strictObject({
  id: UuidV7Schema,
  sortKey: z.string().min(1).max(256),
});
export type CursorPayload = z.infer<typeof CursorPayloadSchema>;

export const PaginationLimitSchema = z.coerce
  .number()
  .int()
  .min(1)
  .max(PAGINATION_MAX_LIMIT)
  .default(PAGINATION_DEFAULT_LIMIT);

export const PaginationQuerySchema = z.strictObject({
  cursor: CursorSchema.optional(),
  limit: PaginationLimitSchema,
});
export type PaginationQuery = z.infer<typeof PaginationQuerySchema>;
export type PaginationQueryInput = z.input<typeof PaginationQuerySchema>;

export const PageInfoSchema = z
  .object({
    nextCursor: CursorSchema.nullable(),
    hasMore: z.boolean(),
  })
  .meta({ id: 'PageInfo' });
export type PageInfo = z.infer<typeof PageInfoSchema>;

export function paginatedResponseSchema<Item extends z.ZodType>(item: Item) {
  return z.object({ items: z.array(item), pageInfo: PageInfoSchema });
}

export function encodeCursor(payload: CursorPayload): string {
  const bytes = new TextEncoder().encode(JSON.stringify(CursorPayloadSchema.parse(payload)));
  let binary = '';
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
}

/** Returns `null` for anything that is not a cursor produced by `encodeCursor`. */
export function decodeCursor(cursor: string): CursorPayload | null {
  if (!CursorSchema.safeParse(cursor).success) {
    return null;
  }
  try {
    const binary = atob(cursor.replaceAll('-', '+').replaceAll('_', '/'));
    const bytes = Uint8Array.from(binary, (character) => character.charCodeAt(0));
    const json: unknown = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
    const result = CursorPayloadSchema.safeParse(json);
    return result.success ? result.data : null;
  } catch {
    return null;
  }
}
