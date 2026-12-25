import { DEFAULT_HTTP_TIMEOUT_MS } from './constants.js';
import { AuthBaseError } from './errors.js';
import type { AuthBaseErrorCode } from './errors.js';

export async function fetchJson(
  url: string,
  init: RequestInit,
  failureCode: AuthBaseErrorCode,
  failureMessage: string,
): Promise<{ response: Response; body: unknown }> {
  let response: Response;
  try {
    response = await fetch(url, {
      ...init,
      redirect: 'error',
      signal: AbortSignal.timeout(DEFAULT_HTTP_TIMEOUT_MS),
    });
  } catch {
    throw new AuthBaseError(failureCode, failureMessage);
  }

  const text = await response.text();
  if (text === '') {
    return { response, body: null };
  }
  try {
    return { response, body: JSON.parse(text) as unknown };
  } catch {
    throw new AuthBaseError(failureCode, failureMessage);
  }
}

export function formBody(fields: Record<string, string | undefined>): URLSearchParams {
  const body = new URLSearchParams();
  for (const [key, value] of Object.entries(fields)) {
    if (value !== undefined) {
      body.set(key, value);
    }
  }
  return body;
}

export function basicAuthHeader(clientId: string, clientSecret: string): string {
  return `Basic ${Buffer.from(`${clientId}:${clientSecret}`, 'utf8').toString('base64')}`;
}
