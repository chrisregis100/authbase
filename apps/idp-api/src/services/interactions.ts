import {
  parseScopeParameter,
  SCOPES,
  type GetInteractionResponse,
  type InteractionConsentRequest,
  type LoginRequest,
  type Scope,
} from '@authbase/contracts';
import {
  consents,
  newId,
  oauthClients,
  users,
  type Database,
  type OAuthClient,
  type User,
} from '@authbase/db';
import { and, eq, isNull } from 'drizzle-orm';
import type { Redis } from 'ioredis';
import type { IncomingMessage, ServerResponse } from 'node:http';
import type { Interaction } from 'oidc-provider';
import type { Logger } from 'pino';

import type { IdpEnv } from '../config/env.js';
import type { RequestProto } from '../context.js';
import { ApiRequestError } from '../http/api-error.js';
import { applyGrantedScopes, getProviderRuntime } from '../oidc/index.js';
import { applyTrustedForwardedHeaders } from '../oidc/proxy.js';
import { writeAuditLog, type AuditContext } from './audit.js';
import { loginWithPassword, type AuthServiceDeps } from './auth.js';
import { matchInteractionCookie } from './interaction-cookie.js';
import type { CreatedSession } from './session.js';

const SCOPE_COPY: Record<Scope, { readonly label: string; readonly description: string }> = {
  openid: {
    label: 'Confirmer votre identité',
    description: 'Permet à l’application de confirmer votre identité AuthBase.',
  },
  profile: {
    label: 'Consulter votre nom et photo de profil',
    description: 'Nom, photo de profil et date de dernière mise à jour.',
  },
  email: {
    label: 'Consulter votre adresse email et son statut de vérification',
    description: 'Adresse email et indicateur de vérification.',
  },
  offline_access: {
    label: 'Maintenir votre connexion en arrière-plan',
    description: 'Autorise l’émission d’un jeton de rafraîchissement.',
  },
};

export interface InteractionHttp {
  readonly incoming: IncomingMessage;
  readonly outgoing: ServerResponse;
  readonly proto: RequestProto;
  readonly host: string;
  readonly clientIp: string;
}

export interface LoadedInteraction {
  readonly uid: string;
  readonly promptName: 'login' | 'consent';
  readonly promptReasons: readonly string[];
  readonly params: Record<string, unknown>;
  readonly grantId: string | undefined;
  readonly client: OAuthClient;
  readonly interaction: Interaction;
}

export type InteractionLoginResult =
  | {
      readonly kind: 'redirect';
      readonly redirectTo: string;
      readonly created: CreatedSession;
    }
  | {
      readonly kind: 'email_not_verified';
      readonly created: CreatedSession;
    };

export function requireInteractionCookie(
  uid: string,
  cookieHeader: string | undefined,
  env: IdpEnv,
): void {
  const match = matchInteractionCookie({
    uid,
    cookieHeader,
    cookieSecure: env.cookieSecure,
    cookieSigningSecrets: env.cookieSigningSecrets,
  });
  if (match.kind !== 'match') {
    throw new ApiRequestError('INTERACTION_NOT_FOUND');
  }
}

export async function loadInteraction(input: {
  readonly uid: string;
  readonly cookieHeader: string | undefined;
  readonly env: IdpEnv;
  readonly db: Database;
  readonly redis: Redis;
  readonly logger: Logger;
  readonly http: InteractionHttp;
}): Promise<LoadedInteraction> {
  requireInteractionCookie(input.uid, input.cookieHeader, input.env);
  const runtime = await requireRuntime(input);
  prepareProviderRequest(input.http);

  let interaction: Interaction;
  try {
    interaction = await runtime.provider.interactionDetails(
      input.http.incoming,
      input.http.outgoing,
    );
  } catch (error) {
    throw mapInteractionLookupError(error, true);
  }

  if (interaction.uid !== input.uid) {
    throw new ApiRequestError('INTERACTION_NOT_FOUND');
  }
  if (interaction.isExpired) {
    throw new ApiRequestError('INTERACTION_EXPIRED');
  }

  const promptName = interaction.prompt.name;
  if (promptName !== 'login' && promptName !== 'consent') {
    throw new ApiRequestError('INTERACTION_NOT_FOUND');
  }

  const clientId = stringParam(interaction.params.client_id);
  if (clientId === undefined) {
    throw new ApiRequestError('INTERACTION_NOT_FOUND');
  }
  const client = await findClientByPublicId(input.db, clientId);
  if (client === undefined) {
    throw new ApiRequestError('INTERACTION_NOT_FOUND');
  }
  if (client.status !== 'active') {
    throw new ApiRequestError('CLIENT_DISABLED');
  }

  return {
    uid: interaction.uid,
    promptName,
    promptReasons: interaction.prompt.reasons,
    params: interaction.params,
    grantId: interaction.grantId,
    client,
    interaction,
  };
}

export async function describeInteraction(input: {
  readonly loaded: LoadedInteraction;
  readonly db: Database;
  readonly sessionUser: User | undefined;
}): Promise<GetInteractionResponse> {
  const requested = requestedScopes(input.loaded);
  const granted = await grantedScopesFor(input.db, input.sessionUser?.id, input.loaded.client.id);
  const redirectUri =
    stringParam(input.loaded.params.redirect_uri) ?? input.loaded.client.redirectUris[0];
  const promptParam = stringParam(input.loaded.params.prompt);
  const loginHint = stringParam(input.loaded.params.login_hint);

  return {
    uid: input.loaded.uid,
    prompt: {
      name: input.loaded.promptName,
      reasons: [...input.loaded.promptReasons],
    },
    params: {
      scope: requested.join(' '),
      ...(promptParam !== undefined ? { prompt: promptParam } : {}),
      ...(loginHint !== undefined ? { loginHint } : {}),
    },
    client: {
      clientId: input.loaded.client.clientId,
      name: input.loaded.client.name,
      description: input.loaded.client.description,
      logoUrl: input.loaded.client.logoUrl,
      domain: originOf(redirectUri),
      isFirstParty: input.loaded.client.isFirstParty,
    },
    requestedScopes: requested.map((name) => {
      const copy = isScope(name) ? SCOPE_COPY[name] : { label: name, description: name };
      return {
        name,
        label: copy.label,
        description: copy.description,
        alreadyGranted: granted.has(name),
      };
    }),
    ...(input.sessionUser !== undefined
      ? {
          user: {
            id: input.sessionUser.id,
            email: input.sessionUser.email,
            name: input.sessionUser.name,
            avatarUrl: input.sessionUser.avatarUrl,
            emailVerified: input.sessionUser.emailVerifiedAt !== null,
          },
        }
      : {}),
    mfaRequired: false,
  };
}

export async function loginInteraction(input: {
  readonly deps: AuthServiceDeps;
  readonly loaded: LoadedInteraction;
  readonly body: LoginRequest;
  readonly audit: AuditContext;
  readonly sessionToken: string | undefined;
  readonly http: InteractionHttp;
}): Promise<InteractionLoginResult> {
  if (input.loaded.promptName !== 'login') {
    throw new ApiRequestError('VALIDATION_ERROR', {
      details: { fieldErrors: {}, formErrors: ['Cette interaction n’attend pas une connexion.'] },
    });
  }

  const result = await loginWithPassword(input.deps, input.body, input.audit, input.sessionToken, {
    viaInteraction: true,
  });

  const user = await findUserById(input.deps.db, result.user.id);
  if (user === undefined || user.emailVerifiedAt === null) {
    return { kind: 'email_not_verified', created: result.created };
  }

  await persistFirstPartyConsentIfNeeded({
    db: input.deps.db,
    redis: input.deps.redis,
    env: input.deps.env,
    logger: input.deps.logger,
    audit: input.audit,
    user,
    client: input.loaded.client,
    scopes: requestedScopes(input.loaded),
    prompt: stringParam(input.loaded.params.prompt),
  });

  const redirectTo = await finishInteraction({
    env: input.deps.env,
    db: input.deps.db,
    redis: input.deps.redis,
    logger: input.deps.logger,
    http: input.http,
    uid: input.loaded.uid,
    result: {
      login: {
        accountId: user.id,
        amr: ['pwd'],
        acr: 'urn:authbase:loa:1',
        remember: input.body.rememberMe === true,
        ts: Math.floor(Date.now() / 1000),
      },
    },
  });

  return { kind: 'redirect', redirectTo, created: result.created };
}

export async function consentInteraction(input: {
  readonly deps: AuthServiceDeps;
  readonly loaded: LoadedInteraction;
  readonly body: InteractionConsentRequest;
  readonly user: User;
  readonly sessionId: string;
  readonly audit: AuditContext;
  readonly http: InteractionHttp;
}): Promise<string> {
  if (input.loaded.promptName !== 'consent') {
    throw new ApiRequestError('VALIDATION_ERROR', {
      details: {
        fieldErrors: {},
        formErrors: ['Cette interaction n’attend pas un consentement.'],
      },
    });
  }
  if (input.user.emailVerifiedAt === null) {
    throw new ApiRequestError('EMAIL_NOT_VERIFIED');
  }

  const requested = requestedScopes(input.loaded);
  const approved = new Set<string>(input.body.approvedScopes);
  if (!requested.every((scope) => approved.has(scope))) {
    throw new ApiRequestError('VALIDATION_ERROR', {
      details: {
        fieldErrors: {
          approvedScopes: ['Les scopes approuvés doivent couvrir la demande du client.'],
        },
      },
    });
  }
  if (input.body.approvedScopes.some((scope) => !requested.includes(scope))) {
    throw new ApiRequestError('VALIDATION_ERROR', {
      details: {
        fieldErrors: { approvedScopes: ['Un scope approuvé n’a pas été demandé.'] },
      },
    });
  }

  const previous = await grantedScopesFor(input.deps.db, input.user.id, input.loaded.client.id);
  const union = uniqueScopes([...previous, ...input.body.approvedScopes]);
  const addedScopes = union.filter((scope) => !previous.has(scope));
  const implicit =
    input.loaded.client.isFirstParty &&
    !input.loaded.client.requireConsent &&
    !promptIncludesConsent(stringParam(input.loaded.params.prompt));

  await upsertConsent({
    db: input.deps.db,
    userId: input.user.id,
    clientPk: input.loaded.client.id,
    scopes: union,
  });

  const grantId = await saveConsentGrant({
    env: input.deps.env,
    db: input.deps.db,
    redis: input.deps.redis,
    logger: input.deps.logger,
    accountId: input.user.id,
    clientId: input.loaded.client.clientId,
    grantId: input.loaded.grantId,
    scopes: union,
  });

  await writeAuditLog(
    input.deps.db,
    input.audit,
    {
      eventType: previous.size === 0 ? 'consent.granted' : 'consent.updated',
      outcome: 'success',
      metadata: {
        scopes: union,
        ...(addedScopes.length > 0 ? { addedScopes } : {}),
        implicit,
      },
      actorUserId: input.user.id,
      targetUserId: input.user.id,
      sessionId: input.sessionId,
      clientId: input.loaded.client.clientId,
    },
    input.deps.logger,
  );

  return finishInteraction({
    env: input.deps.env,
    db: input.deps.db,
    redis: input.deps.redis,
    logger: input.deps.logger,
    http: input.http,
    uid: input.loaded.uid,
    result: { consent: { grantId } },
  });
}

export async function abortInteraction(input: {
  readonly deps: AuthServiceDeps;
  readonly loaded: LoadedInteraction;
  readonly audit: AuditContext;
  readonly actorUserId: string | undefined;
  readonly sessionId: string | undefined;
  readonly http: InteractionHttp;
}): Promise<string> {
  await writeAuditLog(
    input.deps.db,
    input.audit,
    {
      eventType: 'oidc.authorize_denied',
      outcome: 'denied',
      metadata: {
        error: 'access_denied',
        scopes: requestedScopes(input.loaded),
      },
      actorUserId: input.actorUserId ?? null,
      targetUserId: input.actorUserId ?? null,
      sessionId: input.sessionId ?? null,
      clientId: input.loaded.client.clientId,
    },
    input.deps.logger,
  );

  return finishInteraction({
    env: input.deps.env,
    db: input.deps.db,
    redis: input.deps.redis,
    logger: input.deps.logger,
    http: input.http,
    uid: input.loaded.uid,
    result: {
      error: 'access_denied',
      error_description: 'The user denied the authorization request',
    },
  });
}

export function interactionRedirectPath(uid: string): string {
  return `/oauth/authorize/${uid}`;
}

async function finishInteraction(input: {
  readonly env: IdpEnv;
  readonly db: Database;
  readonly redis: Redis;
  readonly logger: Logger;
  readonly http: InteractionHttp;
  readonly uid: string;
  readonly result: Record<string, unknown>;
}): Promise<string> {
  const runtime = await requireRuntime(input);
  prepareProviderRequest(input.http);
  try {
    await runtime.provider.interactionResult(
      input.http.incoming,
      input.http.outgoing,
      input.result,
      { mergeWithLastSubmission: false },
    );
  } catch (error) {
    throw mapInteractionLookupError(error, true);
  }
  return interactionRedirectPath(input.uid);
}

async function persistFirstPartyConsentIfNeeded(input: {
  readonly db: Database;
  readonly redis: Redis;
  readonly env: IdpEnv;
  readonly logger: Logger;
  readonly audit: AuditContext;
  readonly user: User;
  readonly client: OAuthClient;
  readonly scopes: readonly string[];
  readonly prompt: string | undefined;
}): Promise<void> {
  if (
    !input.client.isFirstParty ||
    input.client.requireConsent ||
    promptIncludesConsent(input.prompt)
  ) {
    return;
  }
  const previous = await grantedScopesFor(input.db, input.user.id, input.client.id);
  const union = uniqueScopes([...previous, ...input.scopes]);
  const addedScopes = union.filter((scope) => !previous.has(scope));
  await upsertConsent({
    db: input.db,
    userId: input.user.id,
    clientPk: input.client.id,
    scopes: union,
  });
  await saveConsentGrant({
    env: input.env,
    db: input.db,
    redis: input.redis,
    logger: input.logger,
    accountId: input.user.id,
    clientId: input.client.clientId,
    grantId: undefined,
    scopes: union,
  });
  await writeAuditLog(
    input.db,
    input.audit,
    {
      eventType: previous.size === 0 ? 'consent.granted' : 'consent.updated',
      outcome: 'success',
      metadata: {
        scopes: union,
        ...(addedScopes.length > 0 ? { addedScopes } : {}),
        implicit: true,
      },
      actorUserId: input.user.id,
      targetUserId: input.user.id,
      clientId: input.client.clientId,
    },
    input.logger,
  );
}

async function saveConsentGrant(input: {
  readonly env: IdpEnv;
  readonly db: Database;
  readonly redis: Redis;
  readonly logger: Logger;
  readonly accountId: string;
  readonly clientId: string;
  readonly grantId: string | undefined;
  readonly scopes: readonly string[];
}): Promise<string> {
  const runtime = await requireRuntime(input);
  const existing =
    input.grantId === undefined ? undefined : await runtime.provider.Grant.find(input.grantId);
  const grant =
    existing ??
    new runtime.provider.Grant({
      accountId: input.accountId,
      clientId: input.clientId,
    });
  applyGrantedScopes(grant, input.env.issuer, input.scopes.join(' '));
  return grant.save();
}

async function upsertConsent(input: {
  readonly db: Database;
  readonly userId: string;
  readonly clientPk: string;
  readonly scopes: readonly string[];
}): Promise<void> {
  const now = new Date();
  await input.db
    .insert(consents)
    .values({
      id: newId(),
      userId: input.userId,
      clientId: input.clientPk,
      scopes: [...input.scopes],
      grantedAt: now,
      updatedAt: now,
      revokedAt: null,
    })
    .onConflictDoUpdate({
      target: [consents.userId, consents.clientId],
      set: { scopes: [...input.scopes], updatedAt: now, revokedAt: null },
    });
}

async function grantedScopesFor(
  db: Database,
  userId: string | undefined,
  clientPk: string,
): Promise<Set<string>> {
  if (userId === undefined) {
    return new Set();
  }
  const rows = await db
    .select({ scopes: consents.scopes })
    .from(consents)
    .where(
      and(eq(consents.userId, userId), eq(consents.clientId, clientPk), isNull(consents.revokedAt)),
    )
    .limit(1);
  return new Set(rows[0]?.scopes ?? []);
}

async function findClientByPublicId(
  db: Database,
  clientId: string,
): Promise<OAuthClient | undefined> {
  const rows = await db
    .select()
    .from(oauthClients)
    .where(eq(oauthClients.clientId, clientId))
    .limit(1);
  return rows[0];
}

async function findUserById(db: Database, userId: string): Promise<User | undefined> {
  const rows = await db.select().from(users).where(eq(users.id, userId)).limit(1);
  return rows[0];
}

function isScope(value: string): value is Scope {
  return (SCOPES as readonly string[]).includes(value);
}

function requestedScopes(loaded: LoadedInteraction): string[] {
  const raw = stringParam(loaded.params.scope) ?? loaded.client.allowedScopes.join(' ');
  const allowed = new Set(loaded.client.allowedScopes);
  return uniqueScopes(parseScopeParameter(raw)).filter(
    (scope) => isScope(scope) && allowed.has(scope),
  );
}

function uniqueScopes(scopes: readonly string[]): string[] {
  return [...new Set(scopes.filter((scope) => scope.length > 0))];
}

function promptIncludesConsent(prompt: string | undefined): boolean {
  if (prompt === undefined) {
    return false;
  }
  return prompt.split(/\s+/).includes('consent');
}

function originOf(redirectUri: string | undefined): string {
  if (redirectUri === undefined) {
    return 'https://invalid.local';
  }
  try {
    const url = new URL(redirectUri);
    return `${url.protocol}//${url.host}`;
  } catch {
    return redirectUri;
  }
}

function stringParam(value: unknown): string | undefined {
  return typeof value === 'string' && value.length > 0 ? value : undefined;
}

function prepareProviderRequest(http: InteractionHttp): void {
  applyTrustedForwardedHeaders(http.incoming, {
    proto: http.proto,
    host: http.host,
    clientIp: http.clientIp,
  });
}

async function requireRuntime(input: {
  readonly env: IdpEnv;
  readonly db: Database;
  readonly redis: Redis;
  readonly logger: Logger;
}) {
  const runtime = await getProviderRuntime(input);
  if (runtime === undefined) {
    throw new ApiRequestError('SERVICE_UNAVAILABLE');
  }
  return runtime;
}

function mapInteractionLookupError(error: unknown, cookieMatched: boolean): ApiRequestError {
  const name = error instanceof Error ? error.name : '';
  const message = error instanceof Error ? error.message : '';
  if (name === 'SessionNotFound' || message.includes('interaction session')) {
    return new ApiRequestError(cookieMatched ? 'INTERACTION_EXPIRED' : 'INTERACTION_NOT_FOUND');
  }
  if (error instanceof ApiRequestError) {
    return error;
  }
  return new ApiRequestError('INTERNAL_ERROR');
}
