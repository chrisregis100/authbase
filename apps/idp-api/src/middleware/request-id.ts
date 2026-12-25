import { REQUEST_ID_HEADER_NAME } from '@authbase/contracts';
import type { MiddlewareHandler } from 'hono';
import { v7 as uuidv7 } from 'uuid';

import type { AppEnv } from '../context.js';

const REQUEST_ID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

export function isValidRequestId(value: string): boolean {
  return REQUEST_ID_PATTERN.test(value);
}

export function resolveRequestId(header: string | undefined): string {
  if (header !== undefined && isValidRequestId(header.trim())) {
    return header.trim().toLowerCase();
  }
  return uuidv7();
}

export function requestIdMiddleware(): MiddlewareHandler<AppEnv> {
  return async (c, next) => {
    const requestId = resolveRequestId(c.req.header(REQUEST_ID_HEADER_NAME));
    c.set('requestId', requestId);
    c.header(REQUEST_ID_HEADER_NAME, requestId);
    await next();
    c.header(REQUEST_ID_HEADER_NAME, requestId);
  };
}
