import { z } from 'zod';

import {
  AmrSchema,
  NameSchema,
  TimestampSchema,
  UserRoleSchema,
  UuidV7Schema,
} from '../primitives.js';
import { EmailSchema } from '../validation/email.js';
import { PasswordInputSchema } from '../validation/password.js';

/** Single-use token received by email (email verification, password reset). */
const EmailedTokenSchema = z.string().min(1).max(512);

/** Generic acknowledgement of the anti-enumeration endpoints (`SEC-13`). */
const AcceptedResponseSchema = z.object({ message: z.string().min(1) }).meta({ id: 'Accepted' });

export const SessionUserSchema = z
  .object({
    id: UuidV7Schema,
    email: z.string(),
    name: z.string(),
    avatarUrl: z.string().nullable(),
    role: UserRoleSchema,
    emailVerified: z.boolean(),
    mfaEnabled: z.boolean(),
  })
  .meta({ id: 'SessionUser' });
export type SessionUser = z.infer<typeof SessionUserSchema>;

export const GetCsrfTokenResponseSchema = z
  .object({ csrfToken: z.string().min(1) })
  .meta({ id: 'GetCsrfTokenResponse' });
export type GetCsrfTokenResponse = z.infer<typeof GetCsrfTokenResponseSchema>;

export const GetSessionResponseSchema = z
  .discriminatedUnion('authenticated', [
    z.object({ authenticated: z.literal(false) }),
    z.object({
      authenticated: z.literal(true),
      user: SessionUserSchema,
      session: z.object({
        id: UuidV7Schema,
        amr: AmrSchema,
        authTime: TimestampSchema,
        expiresAt: TimestampSchema,
      }),
    }),
  ])
  .meta({ id: 'GetSessionResponse' });
export type GetSessionResponse = z.infer<typeof GetSessionResponseSchema>;

export const RegisterRequestSchema = z
  .strictObject({
    email: EmailSchema,
    password: PasswordInputSchema,
    name: NameSchema,
  })
  .meta({ id: 'RegisterRequest' });
export type RegisterRequest = z.infer<typeof RegisterRequestSchema>;

export const RegisterResponseSchema = AcceptedResponseSchema;
export type RegisterResponse = z.infer<typeof RegisterResponseSchema>;

export const LoginRequestSchema = z
  .strictObject({
    email: EmailSchema,
    password: PasswordInputSchema,
    rememberMe: z.boolean().optional(),
  })
  .meta({ id: 'LoginRequest' });
export type LoginRequest = z.infer<typeof LoginRequestSchema>;

/** Returned instead of a session when a second factor is required (Phase 2). */
export const MfaRequiredResponseSchema = z
  .object({
    status: z.literal('mfa_required'),
    mfaChallengeId: z.string().min(1).max(128),
  })
  .meta({ id: 'MfaRequired' });

export const LoginResponseSchema = z
  .discriminatedUnion('status', [
    z.object({ status: z.literal('authenticated'), user: SessionUserSchema }),
    MfaRequiredResponseSchema,
  ])
  .meta({ id: 'LoginResponse' });
export type LoginResponse = z.infer<typeof LoginResponseSchema>;

export const VerifyEmailRequestSchema = z
  .strictObject({ token: EmailedTokenSchema })
  .meta({ id: 'VerifyEmailRequest' });
export type VerifyEmailRequest = z.infer<typeof VerifyEmailRequestSchema>;

export const VerifyEmailResponseSchema = z
  .object({ verified: z.literal(true) })
  .meta({ id: 'VerifyEmailResponse' });
export type VerifyEmailResponse = z.infer<typeof VerifyEmailResponseSchema>;

/** `email` is required when the caller has no session. */
export const ResendVerificationRequestSchema = z
  .strictObject({ email: EmailSchema.optional() })
  .meta({ id: 'ResendVerificationRequest' });
export type ResendVerificationRequest = z.infer<typeof ResendVerificationRequestSchema>;

export const ResendVerificationResponseSchema = AcceptedResponseSchema;
export type ResendVerificationResponse = z.infer<typeof ResendVerificationResponseSchema>;

export const ForgotPasswordRequestSchema = z
  .strictObject({ email: EmailSchema })
  .meta({ id: 'ForgotPasswordRequest' });
export type ForgotPasswordRequest = z.infer<typeof ForgotPasswordRequestSchema>;

export const ForgotPasswordResponseSchema = AcceptedResponseSchema;
export type ForgotPasswordResponse = z.infer<typeof ForgotPasswordResponseSchema>;

export const ResetPasswordRequestSchema = z
  .strictObject({
    token: EmailedTokenSchema,
    newPassword: PasswordInputSchema,
  })
  .meta({ id: 'ResetPasswordRequest' });
export type ResetPasswordRequest = z.infer<typeof ResetPasswordRequestSchema>;

export const ResetPasswordResponseSchema = z
  .object({ reset: z.literal(true) })
  .meta({ id: 'ResetPasswordResponse' });
export type ResetPasswordResponse = z.infer<typeof ResetPasswordResponseSchema>;
