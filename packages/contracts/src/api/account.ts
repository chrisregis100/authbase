import { z } from 'zod';

import {
  AmrSchema,
  ClientIdSchema,
  NameSchema,
  TimestampSchema,
  UserRoleSchema,
  UuidV7Schema,
} from '../primitives.js';
import { PasswordInputSchema } from '../validation/password.js';
import { HttpsUrlSchema } from '../validation/uri.js';

const CountSchema = z.int().min(0);

export const GetProfileResponseSchema = z
  .object({
    id: UuidV7Schema,
    email: z.string(),
    emailVerified: z.boolean(),
    name: z.string(),
    avatarUrl: z.string().nullable(),
    role: UserRoleSchema,
    mfaEnabled: z.boolean(),
    createdAt: TimestampSchema,
    updatedAt: TimestampSchema,
  })
  .meta({ id: 'GetProfileResponse' });
export type GetProfileResponse = z.infer<typeof GetProfileResponseSchema>;

export const UpdateProfileRequestSchema = z
  .strictObject({
    name: NameSchema.optional(),
    avatarUrl: HttpsUrlSchema.nullable().optional(),
  })
  .meta({ id: 'UpdateProfileRequest' });
export type UpdateProfileRequest = z.infer<typeof UpdateProfileRequestSchema>;

export const UpdateProfileResponseSchema = z
  .object({
    id: UuidV7Schema,
    email: z.string(),
    name: z.string(),
    avatarUrl: z.string().nullable(),
    updatedAt: TimestampSchema,
  })
  .meta({ id: 'UpdateProfileResponse' });
export type UpdateProfileResponse = z.infer<typeof UpdateProfileResponseSchema>;

export const ChangePasswordRequestSchema = z
  .strictObject({
    currentPassword: PasswordInputSchema,
    newPassword: PasswordInputSchema,
  })
  .meta({ id: 'ChangePasswordRequest' });
export type ChangePasswordRequest = z.infer<typeof ChangePasswordRequestSchema>;

export const ChangePasswordResponseSchema = z
  .object({
    rotated: z.literal(true),
    revokedOtherSessionsCount: CountSchema,
  })
  .meta({ id: 'ChangePasswordResponse' });
export type ChangePasswordResponse = z.infer<typeof ChangePasswordResponseSchema>;

export const AccountSessionSchema = z
  .object({
    id: UuidV7Schema,
    isCurrent: z.boolean(),
    deviceLabel: z.string(),
    ipAddress: z.string().nullable(),
    amr: AmrSchema,
    authTime: TimestampSchema,
    lastActiveAt: TimestampSchema,
    expiresAt: TimestampSchema,
    createdAt: TimestampSchema,
  })
  .meta({ id: 'AccountSession' });
export type AccountSession = z.infer<typeof AccountSessionSchema>;

export const ListSessionsResponseSchema = z
  .object({ items: z.array(AccountSessionSchema) })
  .meta({ id: 'ListSessionsResponse' });
export type ListSessionsResponse = z.infer<typeof ListSessionsResponseSchema>;

export const RevokeSessionParamsSchema = z.strictObject({ sessionId: UuidV7Schema });
export type RevokeSessionParams = z.infer<typeof RevokeSessionParamsSchema>;

export const SESSION_REVOCATION_SCOPES = ['others', 'all'] as const;

export const RevokeSessionsQuerySchema = z.strictObject({
  scope: z.enum(SESSION_REVOCATION_SCOPES).default('others'),
});
export type RevokeSessionsQuery = z.infer<typeof RevokeSessionsQuerySchema>;
export type RevokeSessionsQueryInput = z.input<typeof RevokeSessionsQuerySchema>;

export const RevokeSessionsResponseSchema = z
  .object({ revokedCount: CountSchema })
  .meta({ id: 'RevokeSessionsResponse' });
export type RevokeSessionsResponse = z.infer<typeof RevokeSessionsResponseSchema>;

export const AuthorizedAppSchema = z
  .object({
    clientId: ClientIdSchema,
    name: z.string(),
    description: z.string().nullable(),
    logoUrl: z.string().nullable(),
    isFirstParty: z.boolean(),
    scopes: z.array(z.string()),
    grantedAt: TimestampSchema,
    updatedAt: TimestampSchema,
  })
  .meta({ id: 'AuthorizedApp' });
export type AuthorizedApp = z.infer<typeof AuthorizedAppSchema>;

export const ListAuthorizedAppsResponseSchema = z
  .object({ items: z.array(AuthorizedAppSchema) })
  .meta({ id: 'ListAuthorizedAppsResponse' });
export type ListAuthorizedAppsResponse = z.infer<typeof ListAuthorizedAppsResponseSchema>;

export const RevokeAuthorizedAppParamsSchema = z.strictObject({ clientId: ClientIdSchema });
export type RevokeAuthorizedAppParams = z.infer<typeof RevokeAuthorizedAppParamsSchema>;
