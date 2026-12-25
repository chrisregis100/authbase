interface DatabaseDriverError {
  readonly name?: string;
  readonly code?: string;
  readonly constraint?: string;
  readonly table?: string;
  readonly cause?: unknown;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null;
}

function readString(value: unknown): string | undefined {
  return typeof value === 'string' && value.length > 0 ? value : undefined;
}

function asDriverError(value: unknown): DatabaseDriverError | undefined {
  if (!isRecord(value)) {
    return undefined;
  }
  const code = readString(value.code);
  const constraint = readString(value.constraint);
  const table = readString(value.table);
  if (code === undefined && constraint === undefined && table === undefined) {
    return undefined;
  }
  return {
    name: readString(value.name),
    code,
    constraint,
    table,
    cause: value.cause,
  };
}

/**
 * Database driver errors must never be logged as-is (`SEC-14`): `message` and
 * `params` carry bound values, and `cause.detail` can quote a row or a key.
 */
export function toSafeLogError(error: unknown): Record<string, string> {
  const driver = asDriverError(error) ?? asDriverError(isRecord(error) ? error.cause : undefined);
  if (driver !== undefined) {
    return {
      name: driver.name ?? 'DatabaseError',
      // `code` is redacted by SEC-14 (`*.code`); SQLSTATE is logged as `sqlState`.
      ...(driver.code !== undefined ? { sqlState: driver.code } : {}),
      ...(driver.constraint !== undefined ? { constraint: driver.constraint } : {}),
      ...(driver.table !== undefined ? { table: driver.table } : {}),
    };
  }

  if (error instanceof Error) {
    return { name: error.name };
  }
  return { name: 'Error' };
}
