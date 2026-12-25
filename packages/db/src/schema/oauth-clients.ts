import { sql } from 'drizzle-orm';
import { boolean, check, index, pgTable, text, unique, uuid } from 'drizzle-orm/pg-core';

import {
  containsOnly,
  hasNoNullElement,
  isOneOf,
  isSha256Hex,
  primaryId,
  timestamptz,
} from './columns.js';
import { users } from './users.js';

export const OAUTH_CLIENT_TYPES = ['confidential', 'public'] as const;
export type OAuthClientType = (typeof OAUTH_CLIENT_TYPES)[number];

export const OAUTH_CLIENT_STATUSES = ['active', 'disabled'] as const;
export type OAuthClientStatus = (typeof OAUTH_CLIENT_STATUSES)[number];

export const OAUTH_GRANT_TYPES = ['authorization_code', 'refresh_token'] as const;
export type OAuthGrantType = (typeof OAUTH_GRANT_TYPES)[number];

// Specification 5.2, table 4.
export const oauthClients = pgTable(
  'oauth_clients',
  {
    id: primaryId(),
    clientId: text('client_id').notNull(),
    clientSecretHash: text('client_secret_hash'),
    previousClientSecretHash: text('previous_client_secret_hash'),
    previousSecretExpiresAt: timestamptz('previous_secret_expires_at'),
    name: text('name').notNull(),
    description: text('description'),
    logoUrl: text('logo_url'),
    clientType: text('client_type', { enum: OAUTH_CLIENT_TYPES }).notNull(),
    isFirstParty: boolean('is_first_party').notNull().default(false),
    redirectUris: text('redirect_uris').array().notNull(),
    postLogoutRedirectUris: text('post_logout_redirect_uris')
      .array()
      .notNull()
      .default(sql`'{}'::text[]`),
    backchannelLogoutUri: text('backchannel_logout_uri'),
    allowedScopes: text('allowed_scopes')
      .array()
      .notNull()
      .default(sql`ARRAY['openid','profile','email']`),
    grantTypes: text('grant_types', { enum: OAUTH_GRANT_TYPES })
      .array()
      .notNull()
      .default(sql`ARRAY['authorization_code']`),
    requirePkce: boolean('require_pkce').notNull().default(true),
    requireConsent: boolean('require_consent').notNull().default(true),
    status: text('status', { enum: OAUTH_CLIENT_STATUSES }).notNull().default('active'),
    createdBy: uuid('created_by').references(() => users.id, { onDelete: 'set null' }),
    createdAt: timestamptz('created_at').notNull().defaultNow(),
    updatedAt: timestamptz('updated_at').notNull().defaultNow(),
  },
  (table) => [
    unique('oauth_clients_client_id_unique').on(table.clientId),
    index('oauth_clients_status_idx').on(table.status),
    check('oauth_clients_client_type_check', isOneOf(table.clientType, OAUTH_CLIENT_TYPES)),
    check(
      'oauth_clients_secret_matches_type_check',
      sql`(${table.clientType} = 'confidential' AND ${table.clientSecretHash} IS NOT NULL) OR (${table.clientType} = 'public' AND ${table.clientSecretHash} IS NULL)`,
    ),
    check('oauth_clients_client_secret_hash_check', isSha256Hex(table.clientSecretHash)),
    check(
      'oauth_clients_previous_client_secret_hash_check',
      isSha256Hex(table.previousClientSecretHash),
    ),
    check('oauth_clients_redirect_uris_check', sql`cardinality(${table.redirectUris}) >= 1`),
    check('oauth_clients_redirect_uris_no_null_check', hasNoNullElement(table.redirectUris)),
    check(
      'oauth_clients_post_logout_redirect_uris_no_null_check',
      hasNoNullElement(table.postLogoutRedirectUris),
    ),
    // 5.2 writes `'openid' = ANY(allowed_scopes)`, which evaluates to NULL, and so
    // passes, for an array such as `{NULL,profile}`. `@>` never evaluates to NULL.
    check('oauth_clients_allowed_scopes_check', sql`${table.allowedScopes} @> ARRAY['openid']`),
    check('oauth_clients_allowed_scopes_no_null_check', hasNoNullElement(table.allowedScopes)),
    // Not written as a CHECK in 5.2, which only lists the allowed values:
    // added under the 5.1 rule that every enumeration carries an explicit CHECK.
    check('oauth_clients_grant_types_check', containsOnly(table.grantTypes, OAUTH_GRANT_TYPES)),
    check('oauth_clients_grant_types_no_null_check', hasNoNullElement(table.grantTypes)),
    check('oauth_clients_require_pkce_check', sql`${table.requirePkce} = true`),
    check(
      'oauth_clients_require_consent_check',
      sql`${table.isFirstParty} = true OR ${table.requireConsent} = true`,
    ),
    check('oauth_clients_status_check', isOneOf(table.status, OAUTH_CLIENT_STATUSES)),
  ],
);

export type OAuthClient = typeof oauthClients.$inferSelect;
export type NewOAuthClient = typeof oauthClients.$inferInsert;
