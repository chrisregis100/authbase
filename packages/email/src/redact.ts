const SENSITIVE_KEY =
  /pass(word)?|secret|token|authorization|cookie|api[_-]?key|html|text|body|code|credential/i;

const SENSITIVE_QUERY = /([?&](?:token|code|secret|password|access_token|refresh_token)=)[^&#]*/gi;

const BEARER = /\b(Bearer\s+)[A-Za-z0-9._~+/=-]+/gi;

const RESEND_KEY = /\bre_[A-Za-z0-9]+\b/g;

export const REDACTED = '[REDACTED]';

export function redactString(value: string): string {
  return value
    .replace(SENSITIVE_QUERY, `$1${REDACTED}`)
    .replace(BEARER, `$1${REDACTED}`)
    .replace(RESEND_KEY, REDACTED);
}

export function redactForLog(value: unknown): unknown {
  if (typeof value === 'string') {
    return redactString(value);
  }
  if (Array.isArray(value)) {
    return value.map((entry) => redactForLog(entry));
  }
  if (value !== null && typeof value === 'object') {
    const redacted: Record<string, unknown> = {};
    for (const [key, entry] of Object.entries(value)) {
      redacted[key] = SENSITIVE_KEY.test(key) ? REDACTED : redactForLog(entry);
    }
    return redacted;
  }
  return value;
}

export function toSafeLogError(error: unknown): { name: string; code?: string } {
  if (error instanceof Error) {
    const code =
      'code' in error && typeof error.code === 'string' ? redactString(error.code) : undefined;
    return code === undefined ? { name: error.name } : { name: error.name, code };
  }
  return { name: 'Error' };
}
