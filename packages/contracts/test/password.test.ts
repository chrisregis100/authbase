import { describe, expect, it } from 'vitest';

import {
  ChangePasswordRequestSchema,
  checkPasswordPolicy,
  PASSWORD_INPUT_MAX_LENGTH,
  PASSWORD_MAX_LENGTH,
  PASSWORD_MIN_LENGTH,
  PasswordInputSchema,
  passwordLength,
  RegisterRequestSchema,
  ResetPasswordRequestSchema,
} from '../src/index.js';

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

  it('bounds what reaches the hash function', () => {
    expect(PasswordInputSchema.safeParse('').success).toBe(false);
    expect(PasswordInputSchema.safeParse('x'.repeat(PASSWORD_INPUT_MAX_LENGTH)).success).toBe(true);
    expect(PasswordInputSchema.safeParse('x'.repeat(PASSWORD_INPUT_MAX_LENGTH + 1)).success).toBe(
      false,
    );
    expect(PasswordInputSchema.safeParse(123456789012).success).toBe(false);
  });
});
