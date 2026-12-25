export function thrownBy(run: () => unknown): unknown {
  try {
    run();
  } catch (error) {
    return error;
  }
  return undefined;
}

/** Flips one bit of the first byte of a base64url value, keeping the encoding canonical. */
export function flipBit(base64Url: string): string {
  const bytes = Buffer.from(base64Url, 'base64url');
  bytes[0] = (bytes[0] ?? 0) ^ 0x01;
  return bytes.toString('base64url');
}
