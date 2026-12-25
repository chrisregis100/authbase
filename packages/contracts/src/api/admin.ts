import { z } from 'zod';

import {
  AuditEventTypeSchema,
  AuditLogEntrySchema,
  AuditOutcomeSchema,
  looksLikeSecret,
} from '../audit.js';
import { PaginationQuerySchema, paginatedResponseSchema } from '../pagination.js';
import {
  ClientIdSchema,
  ClientStatusSchema,
  ClientTypeSchema,
  GrantTypeSchema,
  KeyIdSchema,
  NameSchema,
  SigningAlgorithmSchema,
  SigningKeyStatusSchema,
  TimestampFilterSchema,
  TimestampSchema,
  UuidV7Schema,
} from '../primitives.js';
import { ScopeSetSchema } from '../scopes.js';
import { HttpsUrlSchema, RedirectUriSchema } from '../validation/uri.js';

export const CLIENT_DESCRIPTION_MAX_LENGTH = 500;
export const SEARCH_MAX_LENGTH = 100;
export const REASON_MAX_LENGTH = 500;

/** Longest grace period of a secret rotation: `0` in Phase 1, `24` from Phase 2. */
export const ROTATE_SECRET_MAX_GRACE_PERIOD_HOURS = 0;

function hasNoDuplicate(values: readonly string[]): boolean {
  return new Set(values).size === values.length;
}

const RedirectUriListSchema = z
  .array(RedirectUriSchema)
  .refine(hasNoDuplicate, { error: 'Chaque URI ne doit apparaître qu’une fois.' });

/** Grant types of a client: no duplicate, and always `authorization_code`. */
const GrantTypeSetSchema = z
  .array(GrantTypeSchema)
  .min(1)
  .refine(hasNoDuplicate, { error: 'Chaque grant type ne doit apparaître qu’une fois.' })
  .refine((grantTypes) => grantTypes.includes('authorization_code'), {
    error: 'Le grant type authorization_code est obligatoire.',
  });

/** OAuth client as returned to administrators. No secret or secret hash is ever part of it. */
export const OAuthClientSchema = z
  .object({
    id: UuidV7Schema,
    clientId: ClientIdSchema,
    name: z.string(),
    description: z.string().nullable(),
    logoUrl: z.string().nullable(),
    clientType: ClientTypeSchema,
    isFirstParty: z.boolean(),
    redirectUris: z.array(z.string()),
    postLogoutRedirectUris: z.array(z.string()),
    backchannelLogoutUri: z.string().nullable(),
    allowedScopes: z.array(z.string()),
    grantTypes: z.array(GrantTypeSchema),
    requirePkce: z.literal(true),
    requireConsent: z.boolean(),
    status: ClientStatusSchema,
    createdBy: UuidV7Schema.nullable(),
    createdAt: TimestampSchema,
    updatedAt: TimestampSchema,
  })
  .meta({ id: 'OAuthClient' });
export type OAuthClient = z.infer<typeof OAuthClientSchema>;

export const ClientParamsSchema = z.strictObject({ id: UuidV7Schema });
export type ClientParams = z.infer<typeof ClientParamsSchema>;

export const ClientResponseSchema = z
  .object({ client: OAuthClientSchema })
  .meta({ id: 'ClientResponse' });

export const ListClientsQuerySchema = z.strictObject({
  ...PaginationQuerySchema.shape,
  status: ClientStatusSchema.optional(),
  search: z.string().trim().min(1).max(SEARCH_MAX_LENGTH).optional(),
});
export type ListClientsQuery = z.infer<typeof ListClientsQuerySchema>;
export type ListClientsQueryInput = z.input<typeof ListClientsQuerySchema>;

export const ListClientsResponseSchema = paginatedResponseSchema(OAuthClientSchema).meta({
  id: 'ListClientsResponse',
});
export type ListClientsResponse = z.infer<typeof ListClientsResponseSchema>;

const THIRD_PARTY_CONSENT_MESSAGE =
  'Un client tiers (isFirstParty = false) doit conserver requireConsent = true.';

/**
 * `requirePkce` is not an input: PKCE `S256` is mandatory for every client (`SEC-01`), so the
 * property is rejected like any unknown one and always reads `true`.
 */
export const CreateClientRequestSchema = z
  .strictObject({
    name: NameSchema,
    description: z.string().max(CLIENT_DESCRIPTION_MAX_LENGTH).nullable().optional(),
    logoUrl: HttpsUrlSchema.nullable().optional(),
    clientType: ClientTypeSchema,
    isFirstParty: z.boolean().default(false),
    requireConsent: z.boolean().default(true),
    redirectUris: RedirectUriListSchema.min(1),
    postLogoutRedirectUris: RedirectUriListSchema.default([]),
    backchannelLogoutUri: RedirectUriSchema.nullable().optional(),
    allowedScopes: ScopeSetSchema,
    grantTypes: GrantTypeSetSchema,
  })
  .refine((client) => client.isFirstParty || client.requireConsent, {
    path: ['requireConsent'],
    error: THIRD_PARTY_CONSENT_MESSAGE,
  })
  .meta({ id: 'CreateClientRequest' });
export type CreateClientRequest = z.infer<typeof CreateClientRequestSchema>;
export type CreateClientRequestInput = z.input<typeof CreateClientRequestSchema>;

/** `clientSecret` is present for a `confidential` client only, and is never returned again. */
export const CreateClientResponseSchema = z
  .object({
    client: OAuthClientSchema,
    clientSecret: z.string().min(1).optional(),
  })
  .meta({ id: 'CreateClientResponse' });
export type CreateClientResponse = z.infer<typeof CreateClientResponseSchema>;

export const GetClientResponseSchema = ClientResponseSchema;
export type GetClientResponse = z.infer<typeof GetClientResponseSchema>;

/**
 * `clientId` and `clientType` are immutable. The consent rule is only checked here when both
 * `isFirstParty` and `requireConsent` are sent: the server must check it again on the merged
 * client.
 */
export const UpdateClientRequestSchema = z
  .strictObject({
    name: NameSchema.optional(),
    description: z.string().max(CLIENT_DESCRIPTION_MAX_LENGTH).nullable().optional(),
    logoUrl: HttpsUrlSchema.nullable().optional(),
    isFirstParty: z.boolean().optional(),
    requireConsent: z.boolean().optional(),
    redirectUris: RedirectUriListSchema.min(1).optional(),
    postLogoutRedirectUris: RedirectUriListSchema.optional(),
    backchannelLogoutUri: RedirectUriSchema.nullable().optional(),
    allowedScopes: ScopeSetSchema.optional(),
    grantTypes: GrantTypeSetSchema.optional(),
    status: ClientStatusSchema.optional(),
    revokeActiveTokens: z.boolean().optional(),
  })
  .refine((client) => !(client.isFirstParty === false && client.requireConsent === false), {
    path: ['requireConsent'],
    error: THIRD_PARTY_CONSENT_MESSAGE,
  })
  .meta({ id: 'UpdateClientRequest' });
export type UpdateClientRequest = z.infer<typeof UpdateClientRequestSchema>;

export const UpdateClientResponseSchema = ClientResponseSchema;
export type UpdateClientResponse = z.infer<typeof UpdateClientResponseSchema>;

export const RotateClientSecretRequestSchema = z
  .strictObject({
    gracePeriodHours: z.int().min(0).max(ROTATE_SECRET_MAX_GRACE_PERIOD_HOURS).optional(),
  })
  .meta({ id: 'RotateClientSecretRequest' });
export type RotateClientSecretRequest = z.infer<typeof RotateClientSecretRequestSchema>;

/** `clientSecret` is never returned again. */
export const RotateClientSecretResponseSchema = z
  .object({
    clientId: ClientIdSchema,
    clientSecret: z.string().min(1),
    previousSecretExpiresAt: TimestampSchema.optional(),
  })
  .meta({ id: 'RotateClientSecretResponse' });
export type RotateClientSecretResponse = z.infer<typeof RotateClientSecretResponseSchema>;

/** `clientId` filters on the public OAuth `client_id`. */
export const ListAuditLogsQuerySchema = z
  .strictObject({
    ...PaginationQuerySchema.shape,
    eventType: AuditEventTypeSchema.optional(),
    actorUserId: UuidV7Schema.optional(),
    targetUserId: UuidV7Schema.optional(),
    clientId: ClientIdSchema.optional(),
    outcome: AuditOutcomeSchema.optional(),
    from: TimestampFilterSchema.optional(),
    to: TimestampFilterSchema.optional(),
  })
  .refine(
    (query) =>
      query.from === undefined ||
      query.to === undefined ||
      Date.parse(query.from) <= Date.parse(query.to),
    { path: ['to'], error: 'La date de fin doit être postérieure à la date de début.' },
  );
export type ListAuditLogsQuery = z.infer<typeof ListAuditLogsQuerySchema>;
export type ListAuditLogsQueryInput = z.input<typeof ListAuditLogsQuerySchema>;

export const ListAuditLogsResponseSchema = paginatedResponseSchema(AuditLogEntrySchema).meta({
  id: 'ListAuditLogsResponse',
});
export type ListAuditLogsResponse = z.infer<typeof ListAuditLogsResponseSchema>;

/** Public metadata of a signing key. The private key never leaves the server. */
export const SigningKeySchema = z
  .object({
    id: UuidV7Schema,
    kid: KeyIdSchema,
    algorithm: SigningAlgorithmSchema,
    status: SigningKeyStatusSchema,
    thumbprint: z.string().min(1),
    activatedAt: TimestampSchema.nullable(),
    expiresAt: TimestampSchema.nullable(),
    revokedAt: TimestampSchema.nullable(),
    createdAt: TimestampSchema,
  })
  .meta({ id: 'SigningKey' });
export type SigningKey = z.infer<typeof SigningKeySchema>;

export const ListSigningKeysResponseSchema = z
  .object({ items: z.array(SigningKeySchema) })
  .meta({ id: 'ListSigningKeysResponse' });
export type ListSigningKeysResponse = z.infer<typeof ListSigningKeysResponseSchema>;

export const SIGNING_KEY_ROTATION_ACTIONS = ['prepare_next', 'promote_next'] as const;

export const RotateSigningKeyRequestSchema = z
  .strictObject({
    action: z.enum(SIGNING_KEY_ROTATION_ACTIONS),
    algorithm: SigningAlgorithmSchema.optional(),
  })
  .meta({ id: 'RotateSigningKeyRequest' });
export type RotateSigningKeyRequest = z.infer<typeof RotateSigningKeyRequestSchema>;

export const RotateSigningKeyResponseSchema = z
  .object({ key: SigningKeySchema })
  .meta({ id: 'RotateSigningKeyResponse' });
export type RotateSigningKeyResponse = z.infer<typeof RotateSigningKeyResponseSchema>;

export const RevokeSigningKeyParamsSchema = z.strictObject({ kid: KeyIdSchema });
export type RevokeSigningKeyParams = z.infer<typeof RevokeSigningKeyParamsSchema>;

/** `reason` is recorded in the audit log, hence the refusal of anything shaped like a secret. */
export const RevokeSigningKeyRequestSchema = z
  .strictObject({
    reason: z
      .string()
      .trim()
      .min(1)
      .max(REASON_MAX_LENGTH)
      .refine((reason) => !looksLikeSecret(reason), {
        error: 'Le motif ne doit contenir aucun secret.',
      }),
  })
  .meta({ id: 'RevokeSigningKeyRequest' });
export type RevokeSigningKeyRequest = z.infer<typeof RevokeSigningKeyRequestSchema>;

export const RevokeSigningKeyResponseSchema = z
  .object({
    revokedKid: KeyIdSchema,
    newActiveKid: KeyIdSchema.optional(),
  })
  .meta({ id: 'RevokeSigningKeyResponse' });
export type RevokeSigningKeyResponse = z.infer<typeof RevokeSigningKeyResponseSchema>;
