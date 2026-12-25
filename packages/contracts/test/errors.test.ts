import { describe, expect, it } from 'vitest';
import { z } from 'zod';

import {
  API_ERROR_CODES,
  API_ERROR_DETAILS_SCHEMAS,
  API_ERROR_STATUS,
  ApiErrorSchema,
  toValidationErrorDetails,
  validationErrorCode,
} from '../src/index.js';
import { USER_ID } from './fixtures.js';

const error = { code: 'UNAUTHORIZED', message: 'Session absente.', requestId: USER_ID };

describe('canonical error codes (specification, section 4.2)', () => {
  it('maps each code to the status of the specification, and defines no other code', () => {
    expect(API_ERROR_STATUS).toEqual({
      VALIDATION_ERROR: 400,
      INVALID_REDIRECT_URI: 400,
      TOKEN_INVALID_OR_EXPIRED: 400,
      CURRENT_PASSWORD_INVALID: 400,
      UNAUTHORIZED: 401,
      INVALID_CREDENTIALS: 401,
      MFA_INVALID_CODE: 401,
      FORBIDDEN: 403,
      CSRF_INVALID: 403,
      EMAIL_NOT_VERIFIED: 403,
      CLIENT_DISABLED: 403,
      INTERACTION_NOT_FOUND: 404,
      CLIENT_NOT_FOUND: 404,
      SESSION_NOT_FOUND: 404,
      CONSENT_NOT_FOUND: 404,
      CLIENT_ID_CONFLICT: 409,
      KEY_ROTATION_CONFLICT: 409,
      INTERACTION_EXPIRED: 410,
      PASSWORD_POLICY_VIOLATION: 422,
      ACCOUNT_LOCKED: 423,
      RATE_LIMITED: 429,
      INTERNAL_ERROR: 500,
      SERVICE_UNAVAILABLE: 503,
    });
    expect(API_ERROR_CODES).toHaveLength(23);
  });
});

describe('ApiErrorSchema', () => {
  it('accepts the example of the specification', () => {
    const example = {
      code: 'VALIDATION_ERROR',
      message: 'Les données soumises sont invalides.',
      details: { fieldErrors: { email: ["Format d'adresse email invalide."] } },
      requestId: '019b54a8-2c3d-7e10-9a4b-8f12c3d4e5f6',
    };
    expect(ApiErrorSchema.parse(example)).toEqual(example);
  });

  it('requires code, message and requestId; details stays optional', () => {
    expect(ApiErrorSchema.safeParse(error).success).toBe(true);
    for (const field of ['code', 'message', 'requestId'] as const) {
      const { [field]: _removed, ...rest } = error;
      expect(ApiErrorSchema.safeParse(rest).success, field).toBe(false);
    }
    expect(ApiErrorSchema.safeParse({ ...error, message: '' }).success).toBe(false);
    expect(ApiErrorSchema.safeParse({ ...error, requestId: '' }).success).toBe(false);
  });

  it('rejects a code outside the canonical list', () => {
    for (const code of ['NOT_FOUND', 'validation_error', 'invalid_grant', '']) {
      expect(ApiErrorSchema.safeParse({ ...error, code }).success, code).toBe(false);
    }
  });

  it.each(Object.keys(API_ERROR_DETAILS_SCHEMAS))('requires the details of %s', (code) => {
    expect(ApiErrorSchema.safeParse({ ...error, code }).success).toBe(false);
    expect(ApiErrorSchema.safeParse({ ...error, code, details: {} }).success).toBe(false);
  });

  it('checks the details of ACCOUNT_LOCKED and PASSWORD_POLICY_VIOLATION', () => {
    const locked = { ...error, code: 'ACCOUNT_LOCKED' };
    expect(ApiErrorSchema.safeParse({ ...locked, details: { retryAfterSec: 900 } }).success).toBe(
      true,
    );
    expect(ApiErrorSchema.safeParse({ ...locked, details: { retryAfterSec: -1 } }).success).toBe(
      false,
    );
    expect(ApiErrorSchema.safeParse({ ...locked, details: { retryAfterSec: '900' } }).success).toBe(
      false,
    );

    const policy = { ...error, code: 'PASSWORD_POLICY_VIOLATION' };
    expect(
      ApiErrorSchema.safeParse({ ...policy, details: { violations: ['too_short'] } }).success,
    ).toBe(true);
    expect(ApiErrorSchema.safeParse({ ...policy, details: { violations: [] } }).success).toBe(
      false,
    );
    expect(
      ApiErrorSchema.safeParse({ ...policy, details: { violations: ['no_digit'] } }).success,
    ).toBe(false);
  });

  it('reports a details problem under the details path', () => {
    const result = ApiErrorSchema.safeParse({ ...error, code: 'ACCOUNT_LOCKED', details: {} });
    expect(result.error?.issues[0]?.path).toEqual(['details', 'retryAfterSec']);
  });
});

describe('validation error helpers', () => {
  const schema = z.strictObject({
    email: z.email(),
    tags: z.array(z.string().min(2)),
    nested: z.strictObject({ count: z.int() }),
  });

  it('keys fieldErrors by dotted path and lists object-level issues in formErrors', () => {
    const result = schema.safeParse({
      email: 'nope',
      tags: ['ok', 'x'],
      nested: { count: 1.5 },
      extra: true,
    });
    const details = toValidationErrorDetails(result.error?.issues ?? []);
    expect(Object.keys(details.fieldErrors).sort()).toEqual(['email', 'nested.count', 'tags.1']);
    expect(details.formErrors).toHaveLength(1);
    expect(ApiErrorSchema.safeParse({ ...error, code: 'VALIDATION_ERROR', details }).success).toBe(
      true,
    );
  });

  it('omits formErrors when there is none and groups the messages of one field', () => {
    const twoRules = z.strictObject({
      name: z
        .string()
        .min(3)
        .regex(/^[a-z]+$/),
    });
    const result = twoRules.safeParse({ name: 'A' });
    const details = toValidationErrorDetails(result.error?.issues ?? []);
    expect(details.fieldErrors['name']).toHaveLength(2);
    expect(details).not.toHaveProperty('formErrors');
  });

  it('never echoes the rejected value', () => {
    const secret = 'hunter2-hunter2-hunter2';
    const result = z.strictObject({ password: z.string().max(5) }).safeParse({ password: secret });
    const details = toValidationErrorDetails(result.error?.issues ?? []);
    expect(JSON.stringify(details)).not.toContain(secret);
  });

  it('defaults to VALIDATION_ERROR', () => {
    const result = schema.safeParse({});
    expect(validationErrorCode(result.error?.issues ?? [])).toBe('VALIDATION_ERROR');
  });
});
