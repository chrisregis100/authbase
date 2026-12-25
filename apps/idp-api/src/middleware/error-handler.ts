import { ApiErrorSchema } from '@authbase/contracts';
import type { Context, ErrorHandler, NotFoundHandler } from 'hono';
import { HTTPException } from 'hono/http-exception';

import type { AppEnv } from '../context.js';
import { isApiRequestError } from '../http/api-error.js';
import { apiErrorBody, errorCodeForStatus, statusForError } from '../http/errors.js';
import { toSafeLogError } from '../logging/db-error.js';

export function errorHandler(): ErrorHandler<AppEnv> {
  return (error, c) => {
    const requestId = readRequestId(c);

    if (isApiRequestError(error)) {
      if (error.code === 'INTERNAL_ERROR' || error.code === 'SERVICE_UNAVAILABLE') {
        c.get('logger').error({ err: toSafeLogError(error), code: error.code }, 'request failed');
      }
      if (error.headers !== undefined) {
        for (const [name, value] of Object.entries(error.headers)) {
          c.header(name, value);
        }
      }
      const status = statusForError(error.code);
      const body = apiErrorBody(error.code, requestId);
      const payload = error.details === undefined ? body : { ...body, details: error.details };
      return c.json(payload, status as 400 | 401 | 403 | 404 | 409 | 410 | 422 | 429 | 500 | 503);
    }

    c.get('logger').error({ err: toSafeLogError(error) }, 'request failed');

    if (error instanceof HTTPException) {
      return jsonError(c, error.status, requestId);
    }
    return jsonError(c, 500, requestId);
  };
}

export function notFoundHandler(): NotFoundHandler<AppEnv> {
  return (c) => jsonError(c, 404, readRequestId(c));
}

function readRequestId(c: Context<AppEnv>): string {
  const requestId: unknown = c.get('requestId');
  return typeof requestId === 'string' && requestId.length > 0 ? requestId : 'unknown';
}

function jsonError(c: Context<AppEnv>, status: number, requestId: string): Response {
  const code = errorCodeForStatus(status);
  const body = apiErrorBody(code, requestId, status === 404 ? 'Ressource introuvable.' : undefined);
  const parsed = ApiErrorSchema.safeParse(
    code === 'VALIDATION_ERROR' ? { ...body, details: { fieldErrors: {} } } : body,
  );
  const payload = parsed.success ? parsed.data : apiErrorBody('INTERNAL_ERROR', requestId);
  return c.json(payload, status as 400 | 401 | 403 | 404 | 429 | 500 | 503);
}
