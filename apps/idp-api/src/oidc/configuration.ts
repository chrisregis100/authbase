import { parseScopeParameter } from '@authbase/contracts';
import { users, type Database } from '@authbase/db';
import { eq } from 'drizzle-orm';
import type { Redis } from 'ioredis';
import { errors, type Configuration } from 'oidc-provider';
import type { Logger } from 'pino';
import type { IdpEnv } from '../config/env.js';
import { compareStoredClientSecret, createOidcAdapterFactory } from './adapter.js';
import { oidcCookieNames } from './cookies.js';
import { userinfoEndpoint } from './discovery.js';
import { loadExistingGrant as loadAuthbaseExistingGrant } from './existing-grant.js';
import type { LoadedSigningKey } from './jwks.js';

export interface ConfigurationInput {
  readonly env: IdpEnv;
  readonly db: Database;
  readonly redis: Redis;
  readonly keys: readonly LoadedSigningKey[];
  readonly logger: Logger;
}

export function buildProviderConfiguration(input: ConfigurationInput): Configuration {
  const names = oidcCookieNames(input.env.cookieSecure);
  const resource = userinfoEndpoint(input.env.issuer);

  return {
    adapter: createOidcAdapterFactory({
      db: input.db,
      redis: input.redis,
      clientSecretPepper: input.env.clientSecretPepper,
    }),
    clients: [],
    jwks: {
      keys: input.keys
        .filter((key) => key.status === 'active')
        .map((key) => ({ ...key.privateJwk })),
    },
    cookies: {
      keys: [...input.env.cookieSigningSecrets],
      names: {
        session: names.session,
        interaction: names.interaction,
        resume: names.resume,
      },
      long: {
        signed: false,
        httpOnly: true,
        sameSite: 'lax',
        secure: input.env.cookieSecure,
        path: '/',
      },
      short: {
        signed: true,
        httpOnly: true,
        sameSite: 'lax',
        secure: input.env.cookieSecure,
        path: '/',
      },
    },
    routes: {
      authorization: '/oauth/authorize',
      token: '/oauth/token',
      revocation: '/oauth/revoke',
      end_session: '/oauth/logout',
      jwks: '/.well-known/jwks.json',
      userinfo: '/oauth/userinfo',
    },
    responseTypes: ['code'],
    scopes: ['openid', 'profile', 'email', 'offline_access'],
    claims: {
      openid: ['sub', 'auth_time', 'sid', 'amr', 'acr'],
      profile: ['name', 'picture', 'updated_at'],
      email: ['email', 'email_verified'],
    },
    clientAuthMethods: ['client_secret_basic', 'client_secret_post', 'none'],
    pkce: {
      required: () => true,
    },
    rotateRefreshToken: true,
    issueRefreshToken: (_ctx, client, code) =>
      client.grantTypeAllowed('refresh_token') && code.scopes.has('offline_access'),
    expiresWithSession: (_ctx, source) => !source.scopes.has('offline_access'),
    ttl: {
      AccessToken: input.env.oidcAccessTokenTtlSec,
      AuthorizationCode: 60,
      IdToken: input.env.oidcIdTokenTtlSec,
      Interaction: 600,
      Session: 14 * 24 * 60 * 60,
      Grant: 30 * 24 * 60 * 60,
      RefreshToken: (_ctx, token) => refreshTokenTtlSec(input.env, token.iiat ?? token.iat),
    },
    features: {
      devInteractions: { enabled: false },
      userinfo: { enabled: false },
      revocation: {
        enabled: true,
        allowedPolicy: (_ctx, client, token) => token.clientId === client.clientId,
      },
      rpInitiatedLogout: { enabled: true },
      introspection: { enabled: false },
      registration: { enabled: false },
      deviceFlow: { enabled: false },
      clientCredentials: { enabled: false },
      resourceIndicators: {
        enabled: true,
        defaultResource: () => resource,
        useGrantedResource: () => true,
        getResourceServerInfo: (_ctx, resourceIndicator) => {
          if (resourceIndicator !== resource) {
            throw new errors.InvalidTarget();
          }
          return {
            scope: 'openid profile email offline_access',
            audience: resource,
            accessTokenFormat: 'jwt',
            accessTokenTTL: input.env.oidcAccessTokenTtlSec,
          };
        },
      },
    },
    interactions: {
      url: (_ctx, interaction) => {
        const prompt = interaction.prompt.name === 'consent' ? 'consent' : 'login';
        return `/${prompt}?interaction=${encodeURIComponent(interaction.uid)}`;
      },
    },
    loadExistingGrant: (ctx) =>
      loadAuthbaseExistingGrant(ctx, {
        db: input.db,
        redis: input.redis,
        env: input.env,
        logger: input.logger,
      }),
    findAccount: async (_ctx, sub) => {
      const rows = await input.db.select().from(users).where(eq(users.id, sub)).limit(1);
      const user = rows[0];
      if (user === undefined || user.status !== 'active') {
        return undefined;
      }
      return {
        accountId: user.id,
        claims: (_use, scope) => {
          const granted = new Set(parseScopeParameter(scope));
          return {
            sub: user.id,
            ...(granted.has('profile')
              ? {
                  name: user.name,
                  ...(user.avatarUrl !== null ? { picture: user.avatarUrl } : {}),
                  updated_at: Math.floor(user.updatedAt.getTime() / 1000),
                }
              : {}),
            ...(granted.has('email')
              ? { email: user.email, email_verified: user.emailVerifiedAt !== null }
              : {}),
          };
        },
      };
    },
    extraTokenClaims: (_ctx, token) => {
      const session = _ctx.oidc.session;
      const sid =
        token.kind === 'AccessToken'
          ? (token.sid ?? token.sessionUid ?? session?.uid)
          : session?.uid;
      const amr = session?.amr ?? ['pwd'];
      const acr =
        session?.acr ?? (amr.includes('otp') ? 'urn:authbase:loa:2' : 'urn:authbase:loa:1');
      const nbf = Math.floor(Date.now() / 1000);
      if (token.kind === 'AccessToken') {
        return {
          ...(sid !== undefined ? { sid } : {}),
          amr,
          nbf,
        };
      }
      return {
        ...(sid !== undefined ? { sid } : {}),
        amr,
        acr,
      };
    },
    conformIdTokenClaims: false,
    renderError: (ctx, out) => {
      const error = typeof out.error === 'string' ? out.error : 'server_error';
      ctx.status = 303;
      ctx.redirect(errorPage(input.env.publicOrigin, error));
    },
    discovery: {
      response_modes_supported: ['query'],
      userinfo_endpoint: resource,
    },
  };
}

export function bindClientSecretComparer(
  provider: { Client: { prototype: { compareClientSecret: (actual: string) => unknown } } },
  input: { db: Database; pepper: Uint8Array },
): void {
  provider.Client.prototype.compareClientSecret = async function compareClientSecret(
    this: { clientId: string },
    actual: string,
  ): Promise<boolean> {
    return compareStoredClientSecret({
      db: input.db,
      clientId: this.clientId,
      presented: actual,
      pepper: input.pepper,
    });
  };
}

export function bindClientIncludeSid(provider: {
  Client: { prototype: { includeSid: () => boolean } };
}): void {
  provider.Client.prototype.includeSid = function includeSid(): boolean {
    return true;
  };
}

export function bindSessionSid(provider: {
  Session: { prototype: { sidFor: (clientId: string, value?: string) => unknown } };
}): void {
  provider.Session.prototype.sidFor = function sidFor(
    this: { uid: string; authorizationFor: (clientId: string) => { sid?: string } },
    clientId: string,
    value?: string,
  ): string | undefined {
    const authorization = this.authorizationFor(clientId);
    if (value !== undefined) {
      authorization.sid = this.uid;
      return undefined;
    }
    return this.uid;
  };
}

function refreshTokenTtlSec(env: IdpEnv, issuedAt: number | undefined): number {
  const now = Math.floor(Date.now() / 1000);
  const iiat = issuedAt ?? now;
  const remainingAbs = iiat + env.oidcRefreshTokenAbsTtlSec - now;
  return Math.max(1, Math.min(env.oidcRefreshTokenIdleTtlSec, remainingAbs));
}

function errorPage(publicOrigin: string, error: string): string {
  const url = new URL('/error', publicOrigin.endsWith('/') ? publicOrigin : `${publicOrigin}/`);
  url.searchParams.set('error', error);
  return url.toString();
}
