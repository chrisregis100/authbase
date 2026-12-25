import { z } from 'zod';

import { EmailError } from './errors.js';

export const EMAIL_PROVIDERS = ['resend', 'smtp', 'console'] as const;
export type EmailProvider = (typeof EMAIL_PROVIDERS)[number];

export const DEFAULT_EMAIL_FROM = 'AuthBase <no-reply@authbase.local>';
export const DEFAULT_SMTP_HOST = 'localhost';
export const DEFAULT_SMTP_PORT = 1025;

export interface SmtpConfig {
  readonly host: string;
  readonly port: number;
  readonly user?: string;
  readonly pass?: string;
}

export interface EmailConfig {
  readonly provider: EmailProvider;
  readonly from: string;
  readonly nodeEnv: string;
  readonly resendApiKey?: string;
  readonly smtp?: SmtpConfig;
}

const emailFromSchema = z
  .string()
  .trim()
  .min(3)
  .max(320)
  .refine((value) => !/[\r\n]/.test(value), 'EMAIL_FROM must not contain line breaks');

const envSchema = z.object({
  EMAIL_PROVIDER: z.enum(EMAIL_PROVIDERS).default('smtp'),
  EMAIL_FROM: emailFromSchema.default(DEFAULT_EMAIL_FROM),
  NODE_ENV: z.string().default('development'),
  RESEND_API_KEY: z.string().optional(),
  SMTP_HOST: z.string().trim().min(1).default(DEFAULT_SMTP_HOST),
  SMTP_PORT: z.coerce.number().int().min(1).max(65535).default(DEFAULT_SMTP_PORT),
  SMTP_USER: z.string().optional(),
  SMTP_PASS: z.string().optional(),
});

export function loadEmailConfig(env: NodeJS.ProcessEnv = process.env): EmailConfig {
  const parsed = envSchema.safeParse({
    EMAIL_PROVIDER: emptyToUndefined(env.EMAIL_PROVIDER),
    EMAIL_FROM: emptyToUndefined(env.EMAIL_FROM),
    NODE_ENV: emptyToUndefined(env.NODE_ENV),
    RESEND_API_KEY: emptyToUndefined(env.RESEND_API_KEY),
    SMTP_HOST: emptyToUndefined(env.SMTP_HOST),
    SMTP_PORT: emptyToUndefined(env.SMTP_PORT),
    SMTP_USER: emptyToUndefined(env.SMTP_USER),
    SMTP_PASS: emptyToUndefined(env.SMTP_PASS),
  });

  if (!parsed.success) {
    throw new EmailError('INVALID_CONFIG', 'Email configuration is invalid');
  }

  const data = parsed.data;

  if (data.EMAIL_PROVIDER === 'resend') {
    const apiKey = data.RESEND_API_KEY?.trim() ?? '';
    if (apiKey.length === 0) {
      throw new EmailError(
        'INVALID_CONFIG',
        'RESEND_API_KEY is required when EMAIL_PROVIDER=resend',
      );
    }
    return {
      provider: 'resend',
      from: data.EMAIL_FROM,
      nodeEnv: data.NODE_ENV,
      resendApiKey: apiKey,
    };
  }

  if (data.EMAIL_PROVIDER === 'smtp') {
    const user = data.SMTP_USER;
    const pass = data.SMTP_PASS;
    if ((user === undefined) !== (pass === undefined)) {
      throw new EmailError(
        'INVALID_CONFIG',
        'SMTP_USER and SMTP_PASS must both be set or both be omitted',
      );
    }
    const smtp: SmtpConfig = {
      host: data.SMTP_HOST,
      port: data.SMTP_PORT,
      ...(user !== undefined && pass !== undefined ? { user, pass } : {}),
    };
    return {
      provider: 'smtp',
      from: data.EMAIL_FROM,
      nodeEnv: data.NODE_ENV,
      smtp,
    };
  }

  return {
    provider: 'console',
    from: data.EMAIL_FROM,
    nodeEnv: data.NODE_ENV,
  };
}

function emptyToUndefined(value: string | undefined): string | undefined {
  if (value === undefined) {
    return undefined;
  }
  const trimmed = value.trim();
  return trimmed.length === 0 ? undefined : trimmed;
}
