import { z } from 'zod';

import { emailLocalPart } from './email.js';

export const PASSWORD_MIN_LENGTH = 12;
export const PASSWORD_MAX_LENGTH = 128;

/**
 * Transport ceiling, in UTF-16 code units, of any password field in a request body. It only
 * bounds what reaches the policy check and the hash function: lengths between the policy maximum
 * and this ceiling are reported as `PASSWORD_POLICY_VIOLATION`, not as `VALIDATION_ERROR`.
 */
export const PASSWORD_INPUT_MAX_LENGTH = 1024;

/** Local parts shorter than this are ignored by the `contains_email_local_part` rule. */
export const PASSWORD_LOCAL_PART_MIN_LENGTH = 3;

/**
 * Password as received in a request body. It is never trimmed or otherwise transformed, and it
 * deliberately does not enforce `FR-AUTH-02`: see `checkPasswordPolicy`.
 */
export const PasswordInputSchema = z.string().min(1).max(PASSWORD_INPUT_MAX_LENGTH);

export const PASSWORD_POLICY_VIOLATIONS = [
  'too_short',
  'too_long',
  'contains_email_local_part',
  'same_as_current',
  'compromised',
] as const;
export const PasswordPolicyViolationSchema = z.enum(PASSWORD_POLICY_VIOLATIONS);
export type PasswordPolicyViolation = z.infer<typeof PasswordPolicyViolationSchema>;

export interface PasswordPolicyContext {
  /** Email of the account; its local part must not appear in the password. */
  email?: string;
  /** Password being replaced (`FR-AUTH-08`); the new one must differ from it. */
  currentPassword?: string;
  /**
   * Lookup in the embedded list of the 10 000 most compromised passwords. It receives the
   * lowercased password, so the list must be stored lowercased. The list lives on the server:
   * without this lookup the `compromised` rule is not evaluated.
   */
  isCompromised?: (lowercasedPassword: string) => boolean;
}

/** Length in Unicode code points, so that a passphrase is not penalized for non-BMP characters. */
export function passwordLength(password: string): number {
  let length = 0;
  for (const _codePoint of password) {
    length += 1;
  }
  return length;
}

/** Evaluates `FR-AUTH-02` and returns every unmet criterion; an empty array means compliant. */
export function checkPasswordPolicy(
  password: string,
  context: PasswordPolicyContext = {},
): PasswordPolicyViolation[] {
  const violations: PasswordPolicyViolation[] = [];
  const length = passwordLength(password);
  const lowercased = password.toLowerCase();

  if (length < PASSWORD_MIN_LENGTH) {
    violations.push('too_short');
  }
  if (length > PASSWORD_MAX_LENGTH) {
    violations.push('too_long');
  }
  if (context.email !== undefined) {
    const localPart = emailLocalPart(context.email);
    if (
      passwordLength(localPart) >= PASSWORD_LOCAL_PART_MIN_LENGTH &&
      lowercased.includes(localPart)
    ) {
      violations.push('contains_email_local_part');
    }
  }
  if (context.currentPassword !== undefined && context.currentPassword === password) {
    violations.push('same_as_current');
  }
  if (context.isCompromised?.(lowercased) === true) {
    violations.push('compromised');
  }
  return violations;
}
