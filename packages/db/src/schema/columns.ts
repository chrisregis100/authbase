import { sql } from 'drizzle-orm';
import type { SQL } from 'drizzle-orm';
import { customType, timestamp, uuid } from 'drizzle-orm/pg-core';
import type { AnyPgColumn } from 'drizzle-orm/pg-core';

import { newId } from '../ids.js';

/** `id uuid PRIMARY KEY`: no SQL default, the UUIDv7 comes from the application. */
export function primaryId() {
  return uuid('id').primaryKey().$defaultFn(newId);
}

/**
 * `timestamptz(3)`. The millisecond is the precision of a JavaScript `Date`,
 * hence of a pagination cursor: a finer value stored here would never compare
 * equal to the cursor built from it, and keyset pagination would skip rows.
 */
export function timestamptz(name: string) {
  return timestamp(name, { withTimezone: true, mode: 'date', precision: 3 });
}

export const bytea = customType<{ data: Buffer; driverData: Buffer }>({
  dataType: () => 'bytea',
});

function quotedList(values: readonly string[]): SQL {
  return sql.raw(values.map((value) => `'${value.replaceAll("'", "''")}'`).join(', '));
}

/** Body of a `CHECK (column IN (...))` constraint built from an enumeration. */
export function isOneOf(column: AnyPgColumn, values: readonly string[]): SQL {
  return sql`${column} IN (${quotedList(values)})`;
}

/** Body of a `CHECK` constraint that restricts a `text[]` column to an enumeration. */
export function containsOnly(column: AnyPgColumn, values: readonly string[]): SQL {
  return sql`${column} <@ ARRAY[${quotedList(values)}]`;
}

/**
 * Body of a `CHECK` constraint that refuses NULL elements in a `text[]` column.
 * `cardinality` and `@>` accept them, and with one in the array
 * `value = ANY(column)` evaluates to NULL instead of false.
 */
export function hasNoNullElement(column: AnyPgColumn): SQL {
  return sql`array_position(${column}, NULL) IS NULL`;
}

/**
 * Body of a `CHECK` constraint for a column that stores a SHA-256 or
 * HMAC-SHA-256 digest in lowercase hexadecimal. It does not prove the value is
 * a digest; it refuses the raw token or secret stored in its place, which is
 * never 64 hexadecimal digits.
 */
export function isSha256Hex(column: AnyPgColumn): SQL {
  return sql`${column} ~ '^[0-9a-f]{64}$'`;
}
