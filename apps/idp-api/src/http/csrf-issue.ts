import type { Context } from 'hono';

import type { AppEnv } from '../context.js';
import { ApiRequestError } from './api-error.js';
import { setCsrfCookie } from './cookies.js';
import { issueCsrfToken, storeCsrfToken } from '../services/csrf.js';

export async function issueBoundCsrf(
  c: Context<AppEnv>,
  sessionId: string | undefined,
): Promise<void> {
  const issued = issueCsrfToken({
    secrets: c.get('env').cookieSigningSecrets,
    sessionId,
  });
  try {
    await storeCsrfToken(c.get('redis'), issued.tokenId, issued.record);
  } catch {
    throw new ApiRequestError('SERVICE_UNAVAILABLE');
  }
  setCsrfCookie(c, issued.token);
}
