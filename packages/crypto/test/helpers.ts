export function thrownBy(run: () => unknown): unknown {
  try {
    run();
  } catch (error) {
    return error;
  }
  return undefined;
}

/**
 * Passes a value as whatever type a function declares, the way a value read from configuration or
 * from a request body reaches it as `any`.
 */
export function untyped(value: unknown): never {
  return value as never;
}

/** Flips one bit of the first byte of a base64url value, keeping the encoding canonical. */
export function flipBit(base64Url: string): string {
  const bytes = Buffer.from(base64Url, 'base64url');
  bytes[0] = (bytes[0] ?? 0) ^ 0x01;
  return bytes.toString('base64url');
}
