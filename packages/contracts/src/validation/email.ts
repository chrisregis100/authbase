import { z } from 'zod';

/** RFC 5321 upper bound for a forward-path. */
export const EMAIL_MAX_LENGTH = 254;

export function normalizeEmail(email: string): string {
  return email.trim().toLowerCase();
}

/** Email address, normalized with `trim().toLowerCase()` before validation (`FR-AUTH-01`). */
export const EmailSchema = z.string().trim().toLowerCase().max(EMAIL_MAX_LENGTH).check(z.email());

export function emailLocalPart(email: string): string {
  const normalized = normalizeEmail(email);
  const separator = normalized.lastIndexOf('@');
  return separator === -1 ? normalized : normalized.slice(0, separator);
}
