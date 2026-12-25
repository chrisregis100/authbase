import { sql } from 'drizzle-orm';
import { check, index, pgTable, text, unique, uuid } from 'drizzle-orm/pg-core';

import { isSha256Hex, primaryId, timestamptz } from './columns.js';
import { oauthClients } from './oauth-clients.js';
import { sessions } from './sessions.js';
import { users } from './users.js';

export const CODE_CHALLENGE_METHODS = ['S256'] as const;
export type CodeChallengeMethod = (typeof CODE_CHALLENGE_METHODS)[number];

// Specification 5.2, table 5.
export const authorizationCodes = pgTable(
  'authorization_codes',
  {
    id: primaryId(),
    codeHash: text('code_hash').notNull(),
    clientId: uuid('client_id')
      .notNull()
      .references(() => oauthClients.id, { onDelete: 'cascade' }),
    userId: uuid('user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    sessionId: uuid('session_id')
      .notNull()
      .references(() => sessions.id, { onDelete: 'cascade' }),
    redirectUri: text('redirect_uri').notNull(),
    scope: text('scope').notNull(),
    codeChallenge: text('code_challenge').notNull(),
    codeChallengeMethod: text('code_challenge_method', { enum: CODE_CHALLENGE_METHODS })
      .notNull()
      .default('S256'),
    nonce: text('nonce'),
    state: text('state'),
    expiresAt: timestamptz('expires_at').notNull(),
    consumedAt: timestamptz('consumed_at'),
    createdAt: timestamptz('created_at').notNull().defaultNow(),
    // oidc-provider grant that issued this code. Replay revocation uses it
    // after the Redis consumed-code mapping is gone, including access-only grants.
    grantId: text('grant_id'),
  },
  (table) => [
    unique('authorization_codes_code_hash_unique').on(table.codeHash),
    index('auth_codes_expires_idx').on(table.expiresAt),
    check('authorization_codes_code_hash_check', isSha256Hex(table.codeHash)),
    // Unpadded base64url of a SHA-256 digest: the only form an S256 challenge takes.
    check(
      'authorization_codes_code_challenge_check',
      sql`${table.codeChallenge} ~ '^[A-Za-z0-9_-]{43}$'`,
    ),
    check(
      'authorization_codes_code_challenge_method_check',
      sql`${table.codeChallengeMethod} = 'S256'`,
    ),
  ],
);

export type AuthorizationCode = typeof authorizationCodes.$inferSelect;
export type NewAuthorizationCode = typeof authorizationCodes.$inferInsert;
