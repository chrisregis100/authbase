import { describe, expect, it } from 'vitest';

import {
  ChangePasswordRequestSchema,
  checkPasswordPolicy,
  compromisedPasswordKey,
  InteractionLoginRequestSchema,
  LoginRequestSchema,
  PASSWORD_INPUT_MAX_LENGTH,
  PASSWORD_MAX_LENGTH,
  PASSWORD_MIN_LENGTH,
  PasswordInputSchema,
  passwordLength,
  RegisterRequestSchema,
  ResetPasswordRequestSchema,
  toValidationErrorDetails,
  validationErrorCode,
} from '../src/index.js';

/** The same text in fullwidth characters, as an input method can produce it. */
function fullwidth(value: string): string {
  return Array.from(value, (character) =>
    character >= '!' && character <= '~'
      ? String.fromCodePoint((character.codePointAt(0) ?? 0) + 0xfee0)
      : character,
  ).join('');
}

const COMBINING_ACUTE = '\u0301';
const DECOMPOSED_E_ACUTE = `e${COMBINING_ACUTE}`;

describe('password policy (FR-AUTH-02)', () => {
  it('uses the bounds of the specification', () => {
    expect(PASSWORD_MIN_LENGTH).toBe(12);
    expect(PASSWORD_MAX_LENGTH).toBe(128);
  });

  it.each([
    [0, ['too_short']],
    [11, ['too_short']],
    [12, []],
    [13, []],
    [127, []],
    [128, []],
    [129, ['too_long']],
    [1024, ['too_long']],
  ])('judges a password of %i characters as %j', (length, violations) => {
    expect(checkPasswordPolicy('x'.repeat(length))).toEqual(violations);
  });

  it('counts Unicode code points, not UTF-16 code units or bytes', () => {
    const twelveEmoji = '🔐'.repeat(12);
    expect(twelveEmoji.length).toBe(24);
    expect(passwordLength(twelveEmoji)).toBe(12);
    expect(checkPasswordPolicy(twelveEmoji)).toEqual([]);
    expect(checkPasswordPolicy('🔐'.repeat(11))).toEqual(['too_short']);
    expect(checkPasswordPolicy('🔐'.repeat(128))).toEqual([]);
    expect(checkPasswordPolicy('🔐'.repeat(129))).toEqual(['too_long']);
    expect(checkPasswordPolicy('é'.repeat(12))).toEqual([]);
  });

  it('accepts Unicode passphrases without composition rules', () => {
    expect(checkPasswordPolicy('correct horse battery staple')).toEqual([]);
    expect(checkPasswordPolicy('пароль из нескольких слов')).toEqual([]);
    expect(checkPasswordPolicy('aaaaaaaaaaaa')).toEqual([]);
  });

  it('counts leading and trailing spaces instead of trimming them', () => {
    expect(checkPasswordPolicy(' 1234567890 ')).toEqual([]);
    expect(checkPasswordPolicy('            ')).toEqual([]);
    expect(checkPasswordPolicy(' 123456789 ')).toEqual(['too_short']);
  });

  it('forbids the local part of the email, case-insensitively', () => {
    const email = 'Ada.Lovelace@Example.com';
    expect(checkPasswordPolicy('xx-ada.lovelace-2026', { email })).toEqual([
      'contains_email_local_part',
    ]);
    expect(checkPasswordPolicy('xx-ADA.LOVELACE-2026', { email })).toEqual([
      'contains_email_local_part',
    ]);
    expect(checkPasswordPolicy('correct horse battery staple', { email })).toEqual([]);
    expect(checkPasswordPolicy('example.com is the domain', { email })).toEqual([]);
  });

  it('ignores a local part too short to be meaningful', () => {
    expect(checkPasswordPolicy('a very long passphrase', { email: 'a@example.com' })).toEqual([]);
    expect(checkPasswordPolicy('a very long passphrase', { email: 've@example.com' })).toEqual([]);
    expect(checkPasswordPolicy('a very long passphrase', { email: 'ver@example.com' })).toEqual([
      'contains_email_local_part',
    ]);
  });

  it('asks the compromised-password lookup with the lowercased password', () => {
    const seen: string[] = [];
    const isCompromised = (candidate: string) => {
      seen.push(candidate);
      return candidate === 'password123456';
    };
    expect(checkPasswordPolicy('PassWord123456', { isCompromised })).toEqual(['compromised']);
    expect(checkPasswordPolicy('correct horse battery staple', { isCompromised })).toEqual([]);
    expect(seen).toEqual(['password123456', 'correct horse battery staple']);
  });

  it('requires a new password to differ from the current one', () => {
    const currentPassword = 'correct horse battery staple';
    expect(checkPasswordPolicy(currentPassword, { currentPassword })).toEqual(['same_as_current']);
    expect(checkPasswordPolicy(`${currentPassword} `, { currentPassword })).toEqual([]);
  });

  it('reports every unmet criterion at once, on the form that is hashed', () => {
    expect(
      checkPasswordPolicy(fullwidth('ada'), {
        email: 'ada@example.com',
        currentPassword: 'ada',
        isCompromised: (key) => key === 'ada',
      }),
    ).toEqual(['too_short', 'contains_email_local_part', 'same_as_current', 'compromised']);
  });

  it('reports every unmet criterion at once', () => {
    expect(
      checkPasswordPolicy('ada', {
        email: 'ada@example.com',
        currentPassword: 'ada',
        isCompromised: () => true,
      }),
    ).toEqual(['too_short', 'contains_email_local_part', 'same_as_current', 'compromised']);
  });
});

/**
 * `@authbase/crypto` hashes and verifies `password.normalize('NFKC')`. A rule that judged the
 * string as received would judge another password than the one an attacker has to guess.
 */
describe('password policy on the NFKC form that is hashed', () => {
  const isCompromised = (key: string) => key === 'password1234';

  it('finds in the compromised list a password written in fullwidth characters', () => {
    const typed = fullwidth('password1234');
    expect(typed).not.toBe('password1234');
    expect(typed.normalize('NFKC')).toBe('password1234');
    expect(checkPasswordPolicy(typed, { isCompromised })).toEqual(['compromised']);
    expect(checkPasswordPolicy(fullwidth('PassWord1234'), { isCompromised })).toEqual([
      'compromised',
    ]);
  });

  it('asks the lookup with the key the list is built with', () => {
    const seen: string[] = [];
    checkPasswordPolicy(fullwidth('PassWord1234'), {
      isCompromised: (key) => {
        seen.push(key);
        return false;
      },
    });
    expect(seen).toEqual(['password1234']);
    expect(compromisedPasswordKey(fullwidth('PassWord1234'))).toBe('password1234');
    expect(compromisedPasswordKey('PassWord1234')).toBe('password1234');
    // Normalized before it is lowercased: U+210C has no lowercase, its NFKC form `H` has one.
    expect(compromisedPasswordKey('\u210Cunter')).toBe('hunter');
    expect(compromisedPasswordKey(`caf${DECOMPOSED_E_ACUTE}`)).toBe('caf\u00E9');
  });

  it('counts a decomposed character once, as the hash function sees it', () => {
    const six = DECOMPOSED_E_ACUTE.repeat(6);
    expect(Array.from(six)).toHaveLength(12);
    expect(passwordLength(six)).toBe(6);
    expect(checkPasswordPolicy(six)).toEqual(['too_short']);
    expect(checkPasswordPolicy(DECOMPOSED_E_ACUTE.repeat(11))).toEqual(['too_short']);
    expect(checkPasswordPolicy(DECOMPOSED_E_ACUTE.repeat(12))).toEqual([]);
  });

  it('accepts a password of 128 characters however it is written', () => {
    const decomposed = DECOMPOSED_E_ACUTE.repeat(PASSWORD_MAX_LENGTH);
    expect(Array.from(decomposed)).toHaveLength(2 * PASSWORD_MAX_LENGTH);
    expect(checkPasswordPolicy(decomposed)).toEqual([]);
    expect(checkPasswordPolicy(`${decomposed}x`)).toEqual(['too_long']);
    // Five UTF-16 code units for one character: a mathematical alpha and three combining marks.
    const longestWriting = '\u{1D6FC}\u0313\u0300\u0345';
    expect(longestWriting.normalize('NFKC')).toBe('\u1F82');
    const widest = longestWriting.repeat(PASSWORD_MAX_LENGTH);
    expect(widest.length).toBe(5 * PASSWORD_MAX_LENGTH);
    expect(PasswordInputSchema.safeParse(widest).success).toBe(true);
    expect(checkPasswordPolicy(widest)).toEqual([]);
  });

  it('counts what a character expands to, as the hash function sees it', () => {
    // Three ellipses are nine dots, four are twelve.
    expect(checkPasswordPolicy('\u2026'.repeat(3))).toEqual(['too_short']);
    expect(checkPasswordPolicy('\u2026'.repeat(4))).toEqual([]);
    expect(passwordLength('\u2026'.repeat(4))).toBe(12);
    // U+FDFA is the character that expands the most: 18 characters.
    expect(passwordLength('\uFDFA')).toBe(18);
    expect(checkPasswordPolicy('\uFDFA'.repeat(7))).toEqual([]);
    expect(checkPasswordPolicy('\uFDFA'.repeat(8))).toEqual(['too_long']);
    const ceiling = '\uFDFA'.repeat(PASSWORD_INPUT_MAX_LENGTH);
    expect(PasswordInputSchema.safeParse(ceiling).success).toBe(true);
    expect(checkPasswordPolicy(ceiling)).toEqual(['too_long']);
  });

  it('compares the new password and the current one in the same form', () => {
    const currentPassword = 'office-passphrase-1';
    const ligature = 'o\uFB03ce-passphrase-1';
    expect(ligature).not.toBe(currentPassword);
    expect(checkPasswordPolicy(ligature, { currentPassword })).toEqual(['same_as_current']);
    expect(checkPasswordPolicy(currentPassword, { currentPassword: ligature })).toEqual([
      'same_as_current',
    ]);
    expect(
      checkPasswordPolicy(`caf${DECOMPOSED_E_ACUTE} passphrase`, {
        currentPassword: 'caf\u00E9 passphrase',
      }),
    ).toEqual(['same_as_current']);
    // Case is part of the password: only the compatibility writing is set aside.
    expect(checkPasswordPolicy('Office-passphrase-1', { currentPassword })).toEqual([]);
  });

  it('finds the local part of the email written in fullwidth characters', () => {
    const email = 'ada.lovelace@example.com';
    expect(checkPasswordPolicy(`xx-${fullwidth('ada.lovelace')}-2026`, { email })).toEqual([
      'contains_email_local_part',
    ]);
    expect(checkPasswordPolicy(`xx-${fullwidth('ADA.Lovelace')}-2026`, { email })).toEqual([
      'contains_email_local_part',
    ]);
    // The email is brought to the same form, whatever the caller passes.
    expect(
      checkPasswordPolicy('xx-ada.lovelace-2026', {
        email: `${fullwidth('Ada.Lovelace')}@example.com`,
      }),
    ).toEqual(['contains_email_local_part']);
    expect(
      checkPasswordPolicy('xx-ada.lovelace-2026', {
        email: fullwidth('Ada.Lovelace@Example.com'),
      }),
    ).toEqual(['contains_email_local_part']);
    expect(
      checkPasswordPolicy('ren\u00E9e-passphrase-2026', {
        email: `rene${COMBINING_ACUTE}e@example.com`,
      }),
    ).toEqual(['contains_email_local_part']);
  });

  it('measures the local part in the same form', () => {
    // Two characters once composed: too short to be meaningful.
    const email = `${DECOMPOSED_E_ACUTE}${DECOMPOSED_E_ACUTE}@example.com`;
    expect(checkPasswordPolicy('\u00E9\u00E9 is in a long passphrase', { email })).toEqual([]);
  });

  it('keeps an invisible character, which the hash function keeps too', () => {
    const typed = 'pass\u200Bword1234';
    expect(typed.normalize('NFKC')).toBe(typed);
    expect(passwordLength(typed)).toBe(13);
    expect(checkPasswordPolicy(typed, { isCompromised })).toEqual([]);
  });
});

describe('password fields of request bodies', () => {
  it('never trims or otherwise transforms a password', () => {
    expect(PasswordInputSchema.parse('  spaced  password  ')).toBe('  spaced  password  ');
    expect(PasswordInputSchema.parse('MiXeD CaSe')).toBe('MiXeD CaSe');
    const body = { email: 'ada@example.com', password: ' padded password ', name: 'Ada' };
    expect(RegisterRequestSchema.parse(body).password).toBe(' padded password ');
  });

  it('leaves the policy to the server, which answers 422 rather than 400', () => {
    expect(PasswordInputSchema.safeParse('short').success).toBe(true);
    expect(PasswordInputSchema.safeParse('x'.repeat(PASSWORD_MAX_LENGTH + 1)).success).toBe(true);
    expect(ResetPasswordRequestSchema.safeParse({ token: 't', newPassword: 'short' }).success).toBe(
      true,
    );
    expect(
      ChangePasswordRequestSchema.safeParse({ currentPassword: 'a', newPassword: 'b' }).success,
    ).toBe(true);
  });

  it('does not normalize a password either: the hash function does', () => {
    const typed = fullwidth('password1234');
    expect(PasswordInputSchema.parse(typed)).toBe(typed);
    expect(PasswordInputSchema.parse(DECOMPOSED_E_ACUTE.repeat(12))).toBe(
      DECOMPOSED_E_ACUTE.repeat(12),
    );
  });

  /**
   * A lone surrogate has no UTF-8 encoding. The hash function would hash U+FFFD in its place, so
   * that the three passwords below would verify each other.
   */
  it.each([
    ['a lone high surrogate', 'correct horse \uD800 battery'],
    ['another lone high surrogate', 'correct horse \uDBFF battery'],
    ['a lone low surrogate', 'correct horse \uDC00 battery'],
    ['a pair in the wrong order', 'correct horse \uDC00\uD800 battery'],
    ['a surrogate at the end', 'correct horse battery\uD83D'],
    ['a surrogate at the start', '\uDD10correct horse battery'],
  ])('refuses a password with %s', (_label, password) => {
    const result = PasswordInputSchema.safeParse(password);
    expect(result.success).toBe(false);
    const issues = result.error?.issues ?? [];
    expect(validationErrorCode(issues)).toBe('VALIDATION_ERROR');
    expect(issues.map((issue) => issue.message)).toEqual(['Password must be well-formed Unicode']);
  });

  it('accepts a well-formed password, surrogate pairs and U+FFFD included', () => {
    for (const password of ['correct horse 🔐 battery', '🔐'.repeat(12), 'correct \uFFFD horse']) {
      expect(PasswordInputSchema.parse(password)).toBe(password);
    }
  });

  it('refuses a malformed password in every request body that carries one', () => {
    const malformed = 'correct horse \uD800 battery';
    const email = 'ada@example.com';
    const bodies = [
      [RegisterRequestSchema, { email, password: malformed, name: 'Ada' }, 'password'],
      [LoginRequestSchema, { email, password: malformed }, 'password'],
      [InteractionLoginRequestSchema, { email, password: malformed }, 'password'],
      [ResetPasswordRequestSchema, { token: 't', newPassword: malformed }, 'newPassword'],
      [
        ChangePasswordRequestSchema,
        { currentPassword: malformed, newPassword: 'correct horse battery staple' },
        'currentPassword',
      ],
      [
        ChangePasswordRequestSchema,
        { currentPassword: 'correct horse battery staple', newPassword: malformed },
        'newPassword',
      ],
    ] as const;
    for (const [schema, body, field] of bodies) {
      const result = schema.safeParse(body);
      expect(result.success, field).toBe(false);
      const details = toValidationErrorDetails(result.error?.issues ?? []);
      expect(Object.keys(details.fieldErrors)).toEqual([field]);
      expect(JSON.stringify(details)).not.toContain('correct horse');
    }
  });

  it('bounds what reaches the hash function', () => {
    expect(PasswordInputSchema.safeParse('').success).toBe(false);
    expect(PasswordInputSchema.safeParse('x'.repeat(PASSWORD_INPUT_MAX_LENGTH)).success).toBe(true);
    expect(PasswordInputSchema.safeParse('x'.repeat(PASSWORD_INPUT_MAX_LENGTH + 1)).success).toBe(
      false,
    );
    expect(PasswordInputSchema.safeParse(123456789012).success).toBe(false);
  });
});
