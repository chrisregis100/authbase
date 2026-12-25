import type { ApiErrorCode } from '@authbase/contracts';

export class ApiRequestError extends Error {
  readonly code: ApiErrorCode;
  readonly details?: Record<string, unknown>;
  readonly headers?: Readonly<Record<string, string>>;

  constructor(
    code: ApiErrorCode,
    options: {
      readonly details?: Record<string, unknown>;
      readonly headers?: Readonly<Record<string, string>>;
    } = {},
  ) {
    super(code);
    this.name = 'ApiRequestError';
    this.code = code;
    this.details = options.details;
    this.headers = options.headers;
  }
}

export function isApiRequestError(error: unknown): error is ApiRequestError {
  return error instanceof ApiRequestError;
}
