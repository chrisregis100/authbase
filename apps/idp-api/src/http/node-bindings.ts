import type { HttpBindings } from '@hono/node-server';
import type { Context } from 'hono';

import type { AppEnv } from '../context.js';

export function nodeBindings(c: Context<AppEnv>): HttpBindings | undefined {
  const env = c.env as Partial<HttpBindings> | undefined;
  if (env?.incoming !== undefined && env.outgoing !== undefined) {
    return env as HttpBindings;
  }
  return undefined;
}

export function readOutgoingSetCookies(outgoing: HttpBindings['outgoing']): string[] {
  const header = outgoing.getHeader('set-cookie');
  if (header === undefined) {
    return [];
  }
  return Array.isArray(header) ? header.map(String) : [String(header)];
}
