import { sql } from 'drizzle-orm';
import type { SQL } from 'drizzle-orm';
import { customType, timestamp, uuid } from 'drizzle-orm/pg-core';
import type { AnyPgColumn } from 'drizzle-orm/pg-core';

import { newId } from '../ids.js';

/** `id uuid PRIMARY KEY`: no SQL default, the UUIDv7 comes from the application. */
export function primaryId() {
  return uuid('id').primaryKey().$defaultFn(newId);
}

export function timestamptz(name: string) {
  return timestamp(name, { withTimezone: true, mode: 'date' });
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
