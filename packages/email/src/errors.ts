export type EmailErrorCode =
  'INVALID_CONFIG' | 'INVALID_ARGUMENT' | 'RENDER_FAILED' | 'DELIVERY_FAILED';

/**
 * The only error this package throws on purpose. Messages are static descriptions: they never
 * contain an input value, a token, or a provider payload, and no `cause` is attached.
 */
export class EmailError extends Error {
  readonly code: EmailErrorCode;

  constructor(code: EmailErrorCode, message: string) {
    super(message);
    this.name = 'EmailError';
    this.code = code;
  }
}
