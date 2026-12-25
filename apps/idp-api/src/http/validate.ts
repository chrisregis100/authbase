import {
  toValidationErrorDetails,
  validationErrorCode,
  type ValidationErrorDetails,
} from '@authbase/contracts';
import type { Context } from 'hono';
import type { z } from 'zod';

import type { AppEnv } from '../context.js';
import { ApiRequestError } from './api-error.js';

export async function readJsonBody<Schema extends z.ZodType>(
  c: Context<AppEnv>,
  schema: Schema,
): Promise<z.infer<Schema>> {
  let raw: unknown;
  try {
    raw = await c.req.json();
  } catch {
    throw new ApiRequestError('VALIDATION_ERROR', {
      details: { fieldErrors: {}, formErrors: ['Le corps de la requête est invalide.'] },
    });
  }
  const parsed = schema.safeParse(raw);
  if (!parsed.success) {
    const details: ValidationErrorDetails = toValidationErrorDetails(parsed.error.issues);
    throw new ApiRequestError(validationErrorCode(parsed.error.issues), {
      details: details as unknown as Record<string, unknown>,
    });
  }
  return parsed.data;
}

export function readParams<Schema extends z.ZodType>(
  raw: unknown,
  schema: Schema,
): z.infer<Schema> {
  return parseOrThrow(raw, schema);
}

export function readQuery<Schema extends z.ZodType>(raw: unknown, schema: Schema): z.infer<Schema> {
  return parseOrThrow(raw, schema);
}

function parseOrThrow<Schema extends z.ZodType>(raw: unknown, schema: Schema): z.infer<Schema> {
  const parsed = schema.safeParse(raw);
  if (!parsed.success) {
    const details: ValidationErrorDetails = toValidationErrorDetails(parsed.error.issues);
    throw new ApiRequestError(validationErrorCode(parsed.error.issues), {
      details: details as unknown as Record<string, unknown>,
    });
  }
  return parsed.data;
}
