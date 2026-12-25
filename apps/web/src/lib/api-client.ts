import {
  ApiErrorSchema,
  CSRF_HEADER_NAME,
  GetCsrfTokenResponseSchema,
  type ApiError,
} from '@authbase/contracts';

import { readCsrfCookie } from './csrf-cookie';

export interface ApiSuccess<T> {
  readonly ok: true;
  readonly status: number;
  readonly data: T;
}

export interface ApiFailure {
  readonly ok: false;
  readonly status: number;
  readonly error: ApiError | undefined;
}

export type ApiResult<T> = ApiSuccess<T> | ApiFailure;

export class ApiClientError extends Error {
  readonly status: number;
  readonly error: ApiError | undefined;

  constructor(status: number, error: ApiError | undefined) {
    super(error?.message ?? 'Request failed');
    this.name = 'ApiClientError';
    this.status = status;
    this.error = error;
  }
}

export async function apiGet<T>(path: string, parse: (value: unknown) => T): Promise<ApiResult<T>> {
  return request(path, { method: 'GET' }, parse);
}

export async function apiPost<T>(
  path: string,
  body: unknown,
  parse: (value: unknown) => T,
): Promise<ApiResult<T>> {
  return mutate('POST', path, body, parse);
}

export async function apiPatch<T>(
  path: string,
  body: unknown,
  parse: (value: unknown) => T,
): Promise<ApiResult<T>> {
  return mutate('PATCH', path, body, parse);
}

export async function apiDelete<T>(
  path: string,
  parse: (value: unknown) => T,
): Promise<ApiResult<T>> {
  const csrf = await ensureCsrfToken();
  return request(
    path,
    {
      method: 'DELETE',
      headers: {
        [CSRF_HEADER_NAME]: csrf,
      },
    },
    parse,
  );
}

async function mutate<T>(
  method: 'POST' | 'PATCH',
  path: string,
  body: unknown,
  parse: (value: unknown) => T,
): Promise<ApiResult<T>> {
  const csrf = await ensureCsrfToken();
  return request(
    path,
    {
      method,
      headers: {
        'content-type': 'application/json',
        [CSRF_HEADER_NAME]: csrf,
      },
      body: JSON.stringify(body),
    },
    parse,
  );
}

export async function refreshCsrfToken(): Promise<string> {
  const result = await apiGet('/api/v1/auth/csrf', (value) =>
    GetCsrfTokenResponseSchema.parse(value),
  );
  if (!result.ok) {
    throw new ApiClientError(result.status, result.error);
  }
  return result.data.csrfToken;
}

async function ensureCsrfToken(): Promise<string> {
  const existing = typeof document === 'undefined' ? undefined : readCsrfCookie(document.cookie);
  if (existing !== undefined && existing.length > 0) {
    return existing;
  }
  return refreshCsrfToken();
}

async function request<T>(
  path: string,
  init: RequestInit,
  parse: (value: unknown) => T,
): Promise<ApiResult<T>> {
  const response = await fetch(path, {
    ...init,
    credentials: 'include',
    cache: 'no-store',
  });

  if (response.status === 204) {
    return { ok: true, status: 204, data: parse(undefined) };
  }

  const payload: unknown = await readJson(response);
  if (!response.ok) {
    const parsedError = ApiErrorSchema.safeParse(payload);
    return {
      ok: false,
      status: response.status,
      error: parsedError.success ? parsedError.data : undefined,
    };
  }

  return { ok: true, status: response.status, data: parse(payload) };
}

async function readJson(response: Response): Promise<unknown> {
  const text = await response.text();
  if (text.length === 0) {
    return undefined;
  }
  try {
    return JSON.parse(text) as unknown;
  } catch {
    return undefined;
  }
}
