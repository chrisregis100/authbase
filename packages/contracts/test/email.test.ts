import { describe, expect, it } from 'vitest';

import {
  EMAIL_MAX_LENGTH,
  emailLocalPart,
  EmailSchema,
  LoginRequestSchema,
  NameSchema,
  normalizeEmail,
  RegisterRequestSchema,
} from '../src/index.js';

describe('email normalization (FR-AUTH-01)', () => {
  it('trims and lowercases before validating', () => {
    expect(EmailSchema.parse('  Ada.Lovelace@Example.COM \n')).toBe('ada.lovelace@example.com');
    expect(normalizeEmail('  Ada.Lovelace@Example.COM ')).toBe('ada.lovelace@example.com');
  });

  it('gives login and registration the same normalized address', () => {
    const raw = ' ADA@example.com ';
    const login = LoginRequestSchema.parse({ email: raw, password: 'x' });
    const register = RegisterRequestSchema.parse({ email: raw, password: 'x', name: 'Ada' });
    expect(login.email).toBe('ada@example.com');
    expect(register.email).toBe(login.email);
  });

  it.each([
    '',
    '   ',
    'ada',
    'ada@',
    '@example.com',
    'ada@example',
    'ada lovelace@example.com',
    'ada@example.com, eve@example.com',
    'Ada <ada@example.com>',
    'ada@example.com\r\nBcc: eve@example.com',
    'ada@@example.com',
  ])('rejects %j', (email) => {
    expect(EmailSchema.safeParse(email).success).toBe(false);
  });

  it('bounds the length after normalization', () => {
    const domain = '@example.com';
    const longest = `${'a'.repeat(64)}@${'b'.repeat(63)}.${'c'.repeat(63)}.${'d'.repeat(57)}.com`;
    expect(longest.length).toBe(EMAIL_MAX_LENGTH);
    expect(EmailSchema.safeParse(`  ${longest}  `).success).toBe(true);
    expect(EmailSchema.safeParse(`${'a'.repeat(EMAIL_MAX_LENGTH)}${domain}`).success).toBe(false);
  });

  it('extracts the normalized local part', () => {
    expect(emailLocalPart(' Ada.Lovelace@Example.com ')).toBe('ada.lovelace');
  });
});

describe('display name', () => {
  it('is trimmed and holds 1 to 100 characters', () => {
    expect(NameSchema.parse('  Ada Lovelace ')).toBe('Ada Lovelace');
    expect(NameSchema.safeParse('').success).toBe(false);
    expect(NameSchema.safeParse('   ').success).toBe(false);
    expect(NameSchema.safeParse('a'.repeat(100)).success).toBe(true);
    expect(NameSchema.safeParse('a'.repeat(101)).success).toBe(false);
  });
});
