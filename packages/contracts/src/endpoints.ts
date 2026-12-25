import type { z } from 'zod';

import {
  ChangePasswordRequestSchema,
  ChangePasswordResponseSchema,
  GetProfileResponseSchema,
  ListAuthorizedAppsResponseSchema,
  ListSessionsResponseSchema,
  RevokeAuthorizedAppParamsSchema,
  RevokeSessionParamsSchema,
  RevokeSessionsQuerySchema,
  RevokeSessionsResponseSchema,
  UpdateProfileRequestSchema,
  UpdateProfileResponseSchema,
} from './api/account.js';
import {
  ClientParamsSchema,
  CreateClientRequestSchema,
  CreateClientResponseSchema,
  GetClientResponseSchema,
  ListAuditLogsQuerySchema,
  ListAuditLogsResponseSchema,
  ListClientsQuerySchema,
  ListClientsResponseSchema,
  ListSigningKeysResponseSchema,
  RevokeSigningKeyParamsSchema,
  RevokeSigningKeyRequestSchema,
  RevokeSigningKeyResponseSchema,
  RotateClientSecretRequestSchema,
  RotateClientSecretResponseSchema,
  RotateSigningKeyRequestSchema,
  RotateSigningKeyResponseSchema,
  UpdateClientRequestSchema,
  UpdateClientResponseSchema,
} from './api/admin.js';
import {
  ForgotPasswordRequestSchema,
  ForgotPasswordResponseSchema,
  GetCsrfTokenResponseSchema,
  GetSessionResponseSchema,
  LoginRequestSchema,
  LoginResponseSchema,
  RegisterRequestSchema,
  RegisterResponseSchema,
  ResendVerificationRequestSchema,
  ResendVerificationResponseSchema,
  ResetPasswordRequestSchema,
  ResetPasswordResponseSchema,
  VerifyEmailRequestSchema,
  VerifyEmailResponseSchema,
} from './api/auth.js';
import {
  HealthzResponseSchema,
  ReadyzResponseSchema,
  ReadyzUnavailableResponseSchema,
} from './api/health.js';
import {
  GetInteractionResponseSchema,
  InteractionAbortResponseSchema,
  InteractionConsentRequestSchema,
  InteractionConsentResponseSchema,
  InteractionLoginRequestSchema,
  InteractionLoginResponseSchema,
  InteractionParamsSchema,
} from './api/interactions.js';
import type { ApiErrorCode } from './errors.js';

export const ENDPOINT_TAGS = ['health', 'auth', 'interactions', 'account', 'admin'] as const;
export type EndpointTag = (typeof ENDPOINT_TAGS)[number];

/**
 * What a request must carry, following the legend of the specification (section 4.1):
 * - `csrf`: `X-CSRF-Token` header, CSRF cookie and `Origin` check;
 * - `session`: valid session cookie;
 * - `admin`: `session` of a user whose role is `admin`;
 * - `interaction`: valid interaction cookie matching the `uid` of the path.
 * An endpoint that requires none of `session`, `admin` and `interaction` is public.
 */
export const ENDPOINT_AUTH_REQUIREMENTS = ['csrf', 'session', 'admin', 'interaction'] as const;
export type EndpointAuthRequirement = (typeof ENDPOINT_AUTH_REQUIREMENTS)[number];

export type EndpointMethod = 'get' | 'post' | 'patch' | 'delete';

export interface EndpointContract {
  readonly method: EndpointMethod;
  /** Path as written in the specification, with `:name` parameters. */
  readonly path: string;
  readonly tag: EndpointTag;
  readonly summary: string;
  readonly auth: readonly EndpointAuthRequirement[];
  readonly params?: z.ZodObject;
  readonly query?: z.ZodObject;
  /** JSON request body. */
  readonly body?: z.ZodType;
  /** JSON body of each non-error status; `null` when the response has no body. */
  readonly responses: Readonly<Record<number, z.ZodType | null>>;
  /** Canonical error codes the endpoint can answer with, as an `ApiError` body. */
  readonly errors: readonly ApiErrorCode[];
}

function endpoint<const Contract extends EndpointContract>(contract: Contract): Contract {
  return contract;
}

const UNAVAILABLE = ['INTERNAL_ERROR', 'SERVICE_UNAVAILABLE'] as const;
/**
 * `INTERACTION_NOT_FOUND` also answers an interaction whose cookie was replaced by a later
 * authorization request of the same browser: there is one interaction at a time per browser
 * (section 3.4; ADR-0001, E4). The web application shows the same screen for both codes, without
 * any form, which tells the user to start again from the client (section 7.2; ADR-0004, E7).
 */
const INTERACTION = ['INTERACTION_NOT_FOUND', 'INTERACTION_EXPIRED'] as const;
const ADMIN = ['UNAUTHORIZED', 'FORBIDDEN', 'RATE_LIMITED'] as const;

/** Phase 1 endpoints served by `apps/idp-api` (specification, section 4.1). */
export const endpoints = {
  healthz: endpoint({
    method: 'get',
    path: '/healthz',
    tag: 'health',
    summary: 'Liveness probe',
    auth: [],
    responses: { 200: HealthzResponseSchema },
    errors: [],
  }),
  readyz: endpoint({
    method: 'get',
    path: '/readyz',
    tag: 'health',
    summary: 'Readiness probe',
    auth: [],
    responses: { 200: ReadyzResponseSchema, 503: ReadyzUnavailableResponseSchema },
    errors: [],
  }),

  getCsrfToken: endpoint({
    method: 'get',
    path: '/api/v1/auth/csrf',
    tag: 'auth',
    summary: 'Issue a CSRF token and set the CSRF cookie',
    auth: [],
    responses: { 200: GetCsrfTokenResponseSchema },
    errors: [...UNAVAILABLE],
  }),
  getSession: endpoint({
    method: 'get',
    path: '/api/v1/auth/session',
    tag: 'auth',
    summary: 'Describe the current session, if any',
    auth: [],
    responses: { 200: GetSessionResponseSchema },
    errors: [...UNAVAILABLE],
  }),
  register: endpoint({
    method: 'post',
    path: '/api/v1/auth/register',
    tag: 'auth',
    summary: 'Create an account',
    auth: ['csrf'],
    body: RegisterRequestSchema,
    responses: { 202: RegisterResponseSchema },
    errors: [
      'VALIDATION_ERROR',
      'CSRF_INVALID',
      'PASSWORD_POLICY_VIOLATION',
      'RATE_LIMITED',
      ...UNAVAILABLE,
    ],
  }),
  /**
   * A locked account answers `401 INVALID_CREDENTIALS`, the same status, headers and body as an
   * unknown email, `requestId` aside (`FR-AUTH-04`, `FR-AUTH-05`, `SEC-13`; A26). The same
   * `401` is returned when the success write is refused because `password_hash` is no longer
   * the hash this attempt verified (A27).
   */
  login: endpoint({
    method: 'post',
    path: '/api/v1/auth/login',
    tag: 'auth',
    summary: 'Sign in with email and password',
    auth: ['csrf'],
    body: LoginRequestSchema,
    responses: { 200: LoginResponseSchema },
    errors: [
      'VALIDATION_ERROR',
      'INVALID_CREDENTIALS',
      'CSRF_INVALID',
      'RATE_LIMITED',
      ...UNAVAILABLE,
    ],
  }),
  logout: endpoint({
    method: 'post',
    path: '/api/v1/auth/logout',
    tag: 'auth',
    summary: 'Sign out of AuthBase',
    auth: ['csrf'],
    responses: { 204: null },
    errors: ['CSRF_INVALID', ...UNAVAILABLE],
  }),
  verifyEmail: endpoint({
    method: 'post',
    path: '/api/v1/auth/verify-email',
    tag: 'auth',
    summary: 'Confirm an email address',
    auth: ['csrf'],
    body: VerifyEmailRequestSchema,
    responses: { 200: VerifyEmailResponseSchema },
    errors: ['VALIDATION_ERROR', 'TOKEN_INVALID_OR_EXPIRED', 'CSRF_INVALID', ...UNAVAILABLE],
  }),
  resendVerification: endpoint({
    method: 'post',
    path: '/api/v1/auth/resend-verification',
    tag: 'auth',
    summary: 'Send the verification email again',
    auth: ['csrf'],
    body: ResendVerificationRequestSchema,
    responses: { 202: ResendVerificationResponseSchema },
    errors: ['VALIDATION_ERROR', 'CSRF_INVALID', 'RATE_LIMITED', ...UNAVAILABLE],
  }),
  forgotPassword: endpoint({
    method: 'post',
    path: '/api/v1/auth/forgot-password',
    tag: 'auth',
    summary: 'Request a password reset link',
    auth: ['csrf'],
    body: ForgotPasswordRequestSchema,
    responses: { 202: ForgotPasswordResponseSchema },
    errors: ['VALIDATION_ERROR', 'CSRF_INVALID', 'RATE_LIMITED', ...UNAVAILABLE],
  }),
  resetPassword: endpoint({
    method: 'post',
    path: '/api/v1/auth/reset-password',
    tag: 'auth',
    summary: 'Set a new password with a reset token',
    auth: ['csrf'],
    body: ResetPasswordRequestSchema,
    responses: { 200: ResetPasswordResponseSchema },
    errors: [
      'VALIDATION_ERROR',
      'TOKEN_INVALID_OR_EXPIRED',
      'CSRF_INVALID',
      'PASSWORD_POLICY_VIOLATION',
      'RATE_LIMITED',
      ...UNAVAILABLE,
    ],
  }),

  getInteraction: endpoint({
    method: 'get',
    path: '/api/v1/interactions/:uid',
    tag: 'interactions',
    summary: 'Read the context of an OIDC interaction',
    auth: ['interaction'],
    params: InteractionParamsSchema,
    responses: { 200: GetInteractionResponseSchema },
    errors: ['VALIDATION_ERROR', 'CLIENT_DISABLED', ...INTERACTION, ...UNAVAILABLE],
  }),
  /**
   * Same lockout and success-write rules as `login`: a locked account, and a refused success
   * write, both answer `401 INVALID_CREDENTIALS` (`FR-AUTH-04`, `FR-AUTH-05`; A26, A27).
   */
  interactionLogin: endpoint({
    method: 'post',
    path: '/api/v1/interactions/:uid/login',
    tag: 'interactions',
    summary: 'Sign in within an OIDC interaction',
    auth: ['interaction', 'csrf'],
    params: InteractionParamsSchema,
    body: InteractionLoginRequestSchema,
    responses: { 200: InteractionLoginResponseSchema },
    errors: [
      'VALIDATION_ERROR',
      'INVALID_CREDENTIALS',
      'CSRF_INVALID',
      'EMAIL_NOT_VERIFIED',
      'CLIENT_DISABLED',
      ...INTERACTION,
      'RATE_LIMITED',
      ...UNAVAILABLE,
    ],
  }),
  interactionConsent: endpoint({
    method: 'post',
    path: '/api/v1/interactions/:uid/consent',
    tag: 'interactions',
    summary: 'Approve the scopes requested by the client',
    auth: ['interaction', 'session', 'csrf'],
    params: InteractionParamsSchema,
    body: InteractionConsentRequestSchema,
    responses: { 200: InteractionConsentResponseSchema },
    errors: [
      'VALIDATION_ERROR',
      'UNAUTHORIZED',
      'CSRF_INVALID',
      'EMAIL_NOT_VERIFIED',
      'CLIENT_DISABLED',
      ...INTERACTION,
      ...UNAVAILABLE,
    ],
  }),
  interactionAbort: endpoint({
    method: 'post',
    path: '/api/v1/interactions/:uid/abort',
    tag: 'interactions',
    summary: 'Deny the authorization request',
    auth: ['interaction', 'csrf'],
    params: InteractionParamsSchema,
    responses: { 200: InteractionAbortResponseSchema },
    errors: ['VALIDATION_ERROR', 'CSRF_INVALID', ...INTERACTION, ...UNAVAILABLE],
  }),

  getProfile: endpoint({
    method: 'get',
    path: '/api/v1/account/profile',
    tag: 'account',
    summary: 'Read the profile of the signed-in user',
    auth: ['session'],
    responses: { 200: GetProfileResponseSchema },
    errors: ['UNAUTHORIZED', ...UNAVAILABLE],
  }),
  updateProfile: endpoint({
    method: 'patch',
    path: '/api/v1/account/profile',
    tag: 'account',
    summary: 'Update the name or the avatar',
    auth: ['session', 'csrf'],
    body: UpdateProfileRequestSchema,
    responses: { 200: UpdateProfileResponseSchema },
    errors: ['VALIDATION_ERROR', 'UNAUTHORIZED', 'CSRF_INVALID', 'RATE_LIMITED', ...UNAVAILABLE],
  }),
  changePassword: endpoint({
    method: 'post',
    path: '/api/v1/account/password',
    tag: 'account',
    summary: 'Change the password of the signed-in user',
    auth: ['session', 'csrf'],
    body: ChangePasswordRequestSchema,
    responses: { 200: ChangePasswordResponseSchema },
    errors: [
      'VALIDATION_ERROR',
      'CURRENT_PASSWORD_INVALID',
      'UNAUTHORIZED',
      'CSRF_INVALID',
      'PASSWORD_POLICY_VIOLATION',
      'RATE_LIMITED',
      ...UNAVAILABLE,
    ],
  }),
  listSessions: endpoint({
    method: 'get',
    path: '/api/v1/account/sessions',
    tag: 'account',
    summary: 'List the active sessions of the signed-in user',
    auth: ['session'],
    responses: { 200: ListSessionsResponseSchema },
    errors: ['UNAUTHORIZED', ...UNAVAILABLE],
  }),
  revokeSession: endpoint({
    method: 'delete',
    path: '/api/v1/account/sessions/:sessionId',
    tag: 'account',
    summary: 'Revoke one session',
    auth: ['session', 'csrf'],
    params: RevokeSessionParamsSchema,
    responses: { 204: null },
    errors: [
      'VALIDATION_ERROR',
      'UNAUTHORIZED',
      'CSRF_INVALID',
      'SESSION_NOT_FOUND',
      'RATE_LIMITED',
      ...UNAVAILABLE,
    ],
  }),
  revokeSessions: endpoint({
    method: 'delete',
    path: '/api/v1/account/sessions',
    tag: 'account',
    summary: 'Revoke the other sessions, or all of them',
    auth: ['session', 'csrf'],
    query: RevokeSessionsQuerySchema,
    responses: { 200: RevokeSessionsResponseSchema },
    errors: ['VALIDATION_ERROR', 'UNAUTHORIZED', 'CSRF_INVALID', 'RATE_LIMITED', ...UNAVAILABLE],
  }),
  listAuthorizedApps: endpoint({
    method: 'get',
    path: '/api/v1/account/apps',
    tag: 'account',
    summary: 'List the applications the user has authorized',
    auth: ['session'],
    responses: { 200: ListAuthorizedAppsResponseSchema },
    errors: ['UNAUTHORIZED', ...UNAVAILABLE],
  }),
  revokeAuthorizedApp: endpoint({
    method: 'delete',
    path: '/api/v1/account/apps/:clientId',
    tag: 'account',
    summary: 'Revoke the consent given to an application',
    auth: ['session', 'csrf'],
    params: RevokeAuthorizedAppParamsSchema,
    responses: { 204: null },
    errors: [
      'VALIDATION_ERROR',
      'UNAUTHORIZED',
      'CSRF_INVALID',
      'CONSENT_NOT_FOUND',
      'RATE_LIMITED',
      ...UNAVAILABLE,
    ],
  }),

  listClients: endpoint({
    method: 'get',
    path: '/api/v1/admin/clients',
    tag: 'admin',
    summary: 'List OAuth clients',
    auth: ['admin'],
    query: ListClientsQuerySchema,
    responses: { 200: ListClientsResponseSchema },
    errors: ['VALIDATION_ERROR', ...ADMIN, ...UNAVAILABLE],
  }),
  createClient: endpoint({
    method: 'post',
    path: '/api/v1/admin/clients',
    tag: 'admin',
    summary: 'Register an OAuth client',
    auth: ['admin', 'csrf'],
    body: CreateClientRequestSchema,
    responses: { 201: CreateClientResponseSchema },
    errors: [
      'VALIDATION_ERROR',
      'INVALID_REDIRECT_URI',
      'CSRF_INVALID',
      'CLIENT_ID_CONFLICT',
      ...ADMIN,
      ...UNAVAILABLE,
    ],
  }),
  getClient: endpoint({
    method: 'get',
    path: '/api/v1/admin/clients/:id',
    tag: 'admin',
    summary: 'Read an OAuth client',
    auth: ['admin'],
    params: ClientParamsSchema,
    responses: { 200: GetClientResponseSchema },
    errors: ['VALIDATION_ERROR', 'CLIENT_NOT_FOUND', ...ADMIN, ...UNAVAILABLE],
  }),
  updateClient: endpoint({
    method: 'patch',
    path: '/api/v1/admin/clients/:id',
    tag: 'admin',
    summary: 'Update, enable or disable an OAuth client',
    auth: ['admin', 'csrf'],
    params: ClientParamsSchema,
    body: UpdateClientRequestSchema,
    responses: { 200: UpdateClientResponseSchema },
    errors: [
      'VALIDATION_ERROR',
      'INVALID_REDIRECT_URI',
      'CSRF_INVALID',
      'CLIENT_NOT_FOUND',
      ...ADMIN,
      ...UNAVAILABLE,
    ],
  }),
  deleteClient: endpoint({
    method: 'delete',
    path: '/api/v1/admin/clients/:id',
    tag: 'admin',
    summary: 'Delete an OAuth client',
    auth: ['admin', 'csrf'],
    params: ClientParamsSchema,
    responses: { 204: null },
    errors: ['VALIDATION_ERROR', 'CSRF_INVALID', 'CLIENT_NOT_FOUND', ...ADMIN, ...UNAVAILABLE],
  }),
  rotateClientSecret: endpoint({
    method: 'post',
    path: '/api/v1/admin/clients/:id/rotate-secret',
    tag: 'admin',
    summary: 'Rotate the secret of a confidential client',
    auth: ['admin', 'csrf'],
    params: ClientParamsSchema,
    body: RotateClientSecretRequestSchema,
    responses: { 200: RotateClientSecretResponseSchema },
    errors: ['VALIDATION_ERROR', 'CSRF_INVALID', 'CLIENT_NOT_FOUND', ...ADMIN, ...UNAVAILABLE],
  }),
  listAuditLogs: endpoint({
    method: 'get',
    path: '/api/v1/admin/audit-logs',
    tag: 'admin',
    summary: 'Search the audit log',
    auth: ['admin'],
    query: ListAuditLogsQuerySchema,
    responses: { 200: ListAuditLogsResponseSchema },
    errors: ['VALIDATION_ERROR', ...ADMIN, ...UNAVAILABLE],
  }),
  listSigningKeys: endpoint({
    method: 'get',
    path: '/api/v1/admin/keys',
    tag: 'admin',
    summary: 'List the signing keys',
    auth: ['admin'],
    responses: { 200: ListSigningKeysResponseSchema },
    errors: [...ADMIN, ...UNAVAILABLE],
  }),
  rotateSigningKey: endpoint({
    method: 'post',
    path: '/api/v1/admin/keys/rotate',
    tag: 'admin',
    summary: 'Prepare the next signing key, or promote it',
    auth: ['admin', 'csrf'],
    body: RotateSigningKeyRequestSchema,
    responses: { 200: RotateSigningKeyResponseSchema },
    errors: ['VALIDATION_ERROR', 'CSRF_INVALID', 'KEY_ROTATION_CONFLICT', ...ADMIN, ...UNAVAILABLE],
  }),
  revokeSigningKey: endpoint({
    method: 'post',
    path: '/api/v1/admin/keys/:kid/revoke',
    tag: 'admin',
    summary: 'Revoke a signing key',
    auth: ['admin', 'csrf'],
    params: RevokeSigningKeyParamsSchema,
    body: RevokeSigningKeyRequestSchema,
    responses: { 200: RevokeSigningKeyResponseSchema },
    errors: ['VALIDATION_ERROR', 'CSRF_INVALID', 'KEY_ROTATION_CONFLICT', ...ADMIN, ...UNAVAILABLE],
  }),
} as const;

export type EndpointName = keyof typeof endpoints;

/** Replaces the `:name` parameters of an endpoint path, percent-encoding each value. */
export function buildPath(path: string, params: Readonly<Record<string, string>> = {}): string {
  return path.replaceAll(/:([A-Za-z][A-Za-z0-9]*)/g, (_match, name: string) => {
    const value = params[name];
    if (value === undefined) {
      throw new Error(`Missing path parameter: ${name}`);
    }
    return encodeURIComponent(value);
  });
}
