import { z } from 'zod';

import { emailLocalPart } from './email.js';

export const PASSWORD_MIN_LENGTH = 12;
export const PASSWORD_MAX_LENGTH = 128;

/**
 * Transport ceiling, in UTF-16 code units, of any password field in a request body, counted on
 * the string as received. It only bounds what reaches the policy check and the hash function:
 * lengths between the policy maximum and this ceiling are reported as
 * `PASSWORD_POLICY_VIOLATION`, not as `VALIDATION_ERROR`. No password the policy accepts exceeds
 * it, however it is written: see the README.
 */
export const PASSWORD_INPUT_MAX_LENGTH = 1024;

/** Local parts shorter than this are ignored by the `contains_email_local_part` rule. */
export const PASSWORD_LOCAL_PART_MIN_LENGTH = 3;

const LONE_SURROGATE = /\p{Cs}/u;

/**
 * Tells whether a string is well-formed UTF-16. A lone surrogate has no UTF-8 encoding: the hash
 * function would replace it by U+FFFD, and passwords that differ would verify each other.
 */
function isWellFormed(value: string): boolean {
  return !LONE_SURROGATE.test(value);
}

/**
 * Password as received in a request body. It is never trimmed or otherwise transformed, and it
 * deliberately does not enforce `FR-AUTH-02`: see `checkPasswordPolicy`. A string that is not
 * well-formed Unicode is refused, with `400 VALIDATION_ERROR` as any other malformed body.
 */
export const PasswordInputSchema = z
  .string()
  .min(1)
  .max(PASSWORD_INPUT_MAX_LENGTH)
  .refine(isWellFormed, { error: 'Password must be well-formed Unicode' })
  .meta({
    description:
      'Well-formed Unicode string of 1024 UTF-16 code units at most, taken as it is sent. The password policy and the hash apply to its NFKC form.',
  });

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
   * Lookup in the embedded list of the 10 000 most compromised passwords. It receives
   * `compromisedPasswordKey(password)`, so the list must hold the same key for each of its
   * entries. The list lives on the server: without this lookup the `compromised` rule is not
   * evaluated.
   */
  isCompromised?: (key: string) => boolean;
}

/**
 * Form of a password that is hashed and verified: Unicode NFKC (NIST SP 800-63B), which is what
 * `@authbase/crypto` applies. Every rule of the policy is evaluated on this form, so that no rule
 * judges another string than the one an attacker has to guess.
 */
function hashedForm(password: string): string {
  return password.normalize('NFKC');
}

function codePointCount(text: string): number {
  let count = 0;
  for (const _codePoint of text) {
    count += 1;
  }
  return count;
}

/**
 * Length the policy counts: Unicode code points of the NFKC form, so that a passphrase is not
 * penalized for non-BMP characters and that a decomposed writing does not count twice.
 */
export function passwordLength(password: string): number {
  return codePointCount(hashedForm(password));
}

/**
 * Key under which a password is looked up in the list of compromised passwords: its NFKC form,
 * lowercased. The server builds its list with the same function.
 */
export function compromisedPasswordKey(password: string): string {
  return hashedForm(password).toLowerCase();
}

/**
 * Evaluates `FR-AUTH-02` and returns every unmet criterion; an empty array means compliant. The
 * password, the email and the current password are taken as received: each is brought to the
 * NFKC form here, and the password must be hashed as received, never in a form computed outside
 * `@authbase/crypto`.
 */
export function checkPasswordPolicy(
  password: string,
  context: PasswordPolicyContext = {},
): PasswordPolicyViolation[] {
  const violations: PasswordPolicyViolation[] = [];
  const hashed = hashedForm(password);
  const length = codePointCount(hashed);
  const key = hashed.toLowerCase();

  if (length < PASSWORD_MIN_LENGTH) {
    violations.push('too_short');
  }
  if (length > PASSWORD_MAX_LENGTH) {
    violations.push('too_long');
  }
  if (context.email !== undefined) {
    const localPart = emailLocalPart(hashedForm(context.email));
    if (codePointCount(localPart) >= PASSWORD_LOCAL_PART_MIN_LENGTH && key.includes(localPart)) {
      violations.push('contains_email_local_part');
    }
  }
  if (context.currentPassword !== undefined && hashedForm(context.currentPassword) === hashed) {
    violations.push('same_as_current');
  }
  if (context.isCompromised?.(key) === true) {
    violations.push('compromised');
  }
  return violations;
}
