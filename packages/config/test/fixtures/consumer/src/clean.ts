import type { IncomingHttpHeaders } from 'node:http';

export const tokenTypes = ['access', 'refresh'] as const;

export type TokenType = (typeof tokenTypes)[number];

export function readRequestId(headers: IncomingHttpHeaders): string | undefined {
  const value = headers['x-request-id'];
  return Array.isArray(value) ? value[0] : value;
}

export async function loadTokenType(): Promise<TokenType> {
  return Promise.resolve(tokenTypes[0]);
}
