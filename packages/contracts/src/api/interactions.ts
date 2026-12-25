import { z } from 'zod';

import { ClientIdSchema, InteractionUidSchema, UuidV7Schema } from '../primitives.js';
import { ScopeSetSchema } from '../scopes.js';
import { LoginRequestSchema, MfaRequiredResponseSchema } from './auth.js';

export const InteractionParamsSchema = z.strictObject({ uid: InteractionUidSchema });
export type InteractionParams = z.infer<typeof InteractionParamsSchema>;

export const INTERACTION_PROMPTS = ['login', 'consent'] as const;

export const GetInteractionResponseSchema = z
  .object({
    uid: InteractionUidSchema,
    prompt: z.object({
      name: z.enum(INTERACTION_PROMPTS),
      reasons: z.array(z.string()),
    }),
    params: z.object({
      scope: z.string(),
      prompt: z.string().optional(),
      loginHint: z.string().optional(),
    }),
    client: z.object({
      clientId: ClientIdSchema,
      name: z.string(),
      description: z.string().nullable(),
      logoUrl: z.string().nullable(),
      domain: z.string().min(1),
      isFirstParty: z.boolean(),
    }),
    requestedScopes: z.array(
      z.object({
        name: z.string().min(1),
        label: z.string(),
        description: z.string(),
        alreadyGranted: z.boolean(),
      }),
    ),
    user: z
      .object({
        id: UuidV7Schema,
        email: z.string(),
        name: z.string(),
        avatarUrl: z.string().nullable(),
        emailVerified: z.boolean(),
      })
      .optional(),
    mfaRequired: z.boolean().optional(),
  })
  .meta({ id: 'GetInteractionResponse' });
export type GetInteractionResponse = z.infer<typeof GetInteractionResponseSchema>;

/**
 * Tells the browser to resume the authorization request. `redirectTo` is always the same-origin
 * resume path of the OIDC engine, so it is safe to pass to `window.location.assign`. It is also
 * the `Path` of the resume cookie (`COOKIE_NAMES.*.resume`), sent on that navigation only.
 */
export const InteractionRedirectResponseSchema = z
  .object({
    status: z.literal('redirect'),
    redirectTo: z.string().regex(/^\/oauth\/authorize\/[A-Za-z0-9_-]+$/),
  })
  .meta({ id: 'InteractionRedirect' });
export type InteractionRedirectResponse = z.infer<typeof InteractionRedirectResponseSchema>;

export const InteractionLoginRequestSchema = LoginRequestSchema;
export type InteractionLoginRequest = z.infer<typeof InteractionLoginRequestSchema>;

export const InteractionLoginResponseSchema = z
  .discriminatedUnion('status', [InteractionRedirectResponseSchema, MfaRequiredResponseSchema])
  .meta({ id: 'InteractionLoginResponse' });
export type InteractionLoginResponse = z.infer<typeof InteractionLoginResponseSchema>;

export const InteractionConsentRequestSchema = z
  .strictObject({ approvedScopes: ScopeSetSchema })
  .meta({ id: 'InteractionConsentRequest' });
export type InteractionConsentRequest = z.infer<typeof InteractionConsentRequestSchema>;

export const InteractionConsentResponseSchema = InteractionRedirectResponseSchema;
export type InteractionConsentResponse = z.infer<typeof InteractionConsentResponseSchema>;

export const InteractionAbortResponseSchema = InteractionRedirectResponseSchema;
export type InteractionAbortResponse = z.infer<typeof InteractionAbortResponseSchema>;
