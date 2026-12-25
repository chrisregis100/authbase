import { eq, sql } from 'drizzle-orm';
import { describe, expect, it } from 'vitest';

import { consents, oauthClients, users } from '../../src/index.js';
import type { Database, NewOAuthClient } from '../../src/index.js';

import { PASSWORD_HASH } from './support/crypto-samples.js';
import {
  clientSecretDigest,
  codeChallenge,
  hexDigest,
  insertAuthorizationCode,
  insertClient,
  insertConsent,
  insertRefreshToken,
  insertSession,
  insertUser,
  insertVerificationToken,
  opaqueToken,
} from './support/fixtures.js';
import { expectViolation, useDatabase } from './support/harness.js';

// Sections 4.1 and 6 of the Phase 0 security review (findings D-4, D-5, X-5).
// The database cannot prove that a column holds a digest, but it can refuse
// what is stored when the hashing step is forgotten: the raw value never has
// the form of its digest.

const db = useDatabase();

async function insertTokenParents() {
  const user = await insertUser(db);
  const client = await insertClient(db);
  return { clientId: client.id, userId: user.id };
}

async function insertCodeParents() {
  const user = await insertUser(db);
  const session = await insertSession(db, user.id);
  const client = await insertClient(db);
  return { clientId: client.id, userId: user.id, sessionId: session.id };
}

interface DigestColumn {
  column: string;
  constraint: string;
  insert: (database: Database, value: string | null) => Promise<unknown>;
}

const REQUIRED_DIGESTS: DigestColumn[] = [
  {
    column: 'sessions.token_hash',
    constraint: 'sessions_token_hash_check',
    insert: async (database, value) =>
      insertSession(database, (await insertUser(database)).id, { tokenHash: value as never }),
  },
  {
    column: 'verification_tokens.token_hash',
    constraint: 'verification_tokens_token_hash_check',
    insert: async (database, value) =>
      insertVerificationToken(database, (await insertUser(database)).id, {
        tokenHash: value as never,
      }),
  },
  {
    column: 'authorization_codes.code_hash',
    constraint: 'authorization_codes_code_hash_check',
    insert: async (database, value) =>
      insertAuthorizationCode(database, await insertCodeParents(), { codeHash: value as never }),
  },
  {
    column: 'refresh_tokens.token_hash',
    constraint: 'refresh_tokens_token_hash_check',
    insert: async (database, value) =>
      insertRefreshToken(database, await insertTokenParents(), { tokenHash: value as never }),
  },
];

const OPTIONAL_DIGESTS: DigestColumn[] = [
  {
    column: 'oauth_clients.client_secret_hash',
    constraint: 'oauth_clients_client_secret_hash_check',
    insert: (database, value) => insertClient(database, { clientSecretHash: value }),
  },
  {
    column: 'oauth_clients.previous_client_secret_hash',
    constraint: 'oauth_clients_previous_client_secret_hash_check',
    insert: (database, value) => insertClient(database, { previousClientSecretHash: value }),
  },
];

const digest = hexDigest();

const NOT_A_DIGEST: [string, string][] = [
  ['the raw opaque token', opaqueToken()],
  ['a digest in uppercase', digest.toUpperCase()],
  ['a digest in base64url', Buffer.from(digest, 'hex').toString('base64url')],
  ['63 hexadecimal digits', digest.slice(1)],
  ['65 hexadecimal digits', `${digest}0`],
  ['64 characters of which one is not hexadecimal', `${digest.slice(1)}g`],
  ['a digest followed by a line feed', `${digest}\n`],
  ['a digest after a line feed', `\n${digest}`],
  ['a digest with an algorithm prefix', `sha256:${digest}`],
  ['an empty string', ''],
];

describe.each([...REQUIRED_DIGESTS, ...OPTIONAL_DIGESTS])(
  '$column holds a SHA-256 digest in lowercase hexadecimal',
  ({ constraint, insert }) => {
    it('accepts a digest', async () => {
      await expect(insert(db, hexDigest())).resolves.toBeDefined();
    });

    it.each(NOT_A_DIGEST)('refuses %s', async (_label, value) => {
      await expectViolation(insert(db, value), 'check', constraint);
    });
  },
);

describe('digest columns and NULL, which every CHECK lets through', () => {
  it.each(REQUIRED_DIGESTS)('$column is NOT NULL', async ({ insert }) => {
    await expectViolation(insert(db, null), 'notNull');
  });

  it('oauth_clients.client_secret_hash is NULL only for a public client', async () => {
    await expect(
      insertClient(db, { clientType: 'public', clientSecretHash: null }),
    ).resolves.toMatchObject({ clientSecretHash: null });
    await expectViolation(
      insertClient(db, { clientType: 'confidential', clientSecretHash: null }),
      'check',
      'oauth_clients_secret_matches_type_check',
    );
  });

  it('oauth_clients.previous_client_secret_hash is NULL outside a rotation', async () => {
    await expect(insertClient(db)).resolves.toMatchObject({ previousClientSecretHash: null });
  });

  it('refuses a raw secret written by an update, on both secret columns', async () => {
    const client = await insertClient(db);
    const stored = eq(oauthClients.id, client.id);

    await expectViolation(
      db.update(oauthClients).set({ clientSecretHash: opaqueToken() }).where(stored),
      'check',
      'oauth_clients_client_secret_hash_check',
    );
    await expectViolation(
      db.update(oauthClients).set({ previousClientSecretHash: opaqueToken() }).where(stored),
      'check',
      'oauth_clients_previous_client_secret_hash_check',
    );
    await expect(
      db
        .update(oauthClients)
        .set({
          clientSecretHash: clientSecretDigest(),
          previousClientSecretHash: client.clientSecretHash,
        })
        .where(stored),
    ).resolves.toBeDefined();
  });
});

describe('users.password_hash holds an Argon2id hash in PHC format', () => {
  it('accepts the output of hashPassword()', async () => {
    await expect(insertUser(db, { passwordHash: PASSWORD_HASH })).resolves.toMatchObject({
      passwordHash: PASSWORD_HASH,
    });
  });

  it.each([
    ['the password itself', 'correct horse battery staple'],
    ['an Argon2i hash', PASSWORD_HASH.replace('$argon2id$', '$argon2i$')],
    ['an Argon2d hash', PASSWORD_HASH.replace('$argon2id$', '$argon2d$')],
    ['an Argon2id hash of version 16', PASSWORD_HASH.replace('$v=19$', '$v=16$')],
    ['an Argon2id hash without version', PASSWORD_HASH.replace('$v=19$', '$')],
    ['a bcrypt hash', '$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW'],
    ['a hash with an uppercase identifier', PASSWORD_HASH.replace('$argon2id$', '$ARGON2ID$')],
    ['a hash after a space', ` ${PASSWORD_HASH}`],
    ['a SHA-256 digest', hexDigest()],
    ['an empty string', ''],
  ])('refuses %s', async (_label, passwordHash) => {
    await expectViolation(insertUser(db, { passwordHash }), 'check', 'users_password_hash_check');
  });

  it('refuses NULL, which the CHECK lets through: the column is NOT NULL', async () => {
    await expectViolation(insertUser(db, { passwordHash: null as never }), 'notNull');
  });

  it('refuses a password written in clear by an update', async () => {
    const user = await insertUser(db);

    await expectViolation(
      db.update(users).set({ passwordHash: 'new-password' }).where(eq(users.id, user.id)),
      'check',
      'users_password_hash_check',
    );
  });
});

describe('authorization_codes.code_challenge holds an S256 challenge', () => {
  it('accepts the output of computeS256CodeChallenge()', async () => {
    const challenge = codeChallenge();

    await expect(
      insertAuthorizationCode(db, await insertCodeParents(), { codeChallenge: challenge }),
    ).resolves.toMatchObject({ codeChallenge: challenge });
  });

  const challenge = codeChallenge();

  it.each([
    ['42 characters', challenge.slice(1)],
    ['44 characters', `${challenge}A`],
    ['a padded base64url value', `${challenge}=`],
    ['standard base64 with +', `+${challenge.slice(1)}`],
    ['standard base64 with /', `/${challenge.slice(1)}`],
    ['a digest in hexadecimal', hexDigest()],
    ['a plain verifier of 64 characters', 'a'.repeat(64)],
    ['a challenge followed by a line feed', `${challenge}\n`],
    ['an empty string', ''],
  ])('refuses %s', async (_label, value) => {
    await expectViolation(
      insertAuthorizationCode(db, await insertCodeParents(), { codeChallenge: value }),
      'check',
      'authorization_codes_code_challenge_check',
    );
  });
});

describe('text[] columns hold no NULL element', () => {
  // `cardinality(...) >= 1` and `@> ARRAY['openid']` are both true for an array
  // that also holds a NULL element.
  const withNull = (...values: string[]): string[] => [...values, null as never];

  const CLIENT_ARRAYS: [string, Partial<NewOAuthClient>, string][] = [
    [
      'redirect_uris',
      { redirectUris: withNull('https://rp.example.test/callback') },
      'oauth_clients_redirect_uris_no_null_check',
    ],
    ['redirect_uris', { redirectUris: withNull() }, 'oauth_clients_redirect_uris_no_null_check'],
    [
      'post_logout_redirect_uris',
      { postLogoutRedirectUris: withNull('https://rp.example.test/bye') },
      'oauth_clients_post_logout_redirect_uris_no_null_check',
    ],
    [
      'post_logout_redirect_uris',
      { postLogoutRedirectUris: withNull() },
      'oauth_clients_post_logout_redirect_uris_no_null_check',
    ],
    // `allowed_scopes @> ARRAY['openid']` is true for this array.
    [
      'allowed_scopes',
      { allowedScopes: withNull('openid') },
      'oauth_clients_allowed_scopes_no_null_check',
    ],
  ];

  it.each(CLIENT_ARRAYS)('oauth_clients.%s refuses %j', async (_column, overrides, constraint) => {
    await expectViolation(insertClient(db, overrides), 'check', constraint);
  });

  // `grant_types <@ ARRAY[...]` is already false for an array with a NULL
  // element, and PostgreSQL reports the constraints in name order.
  it.each([[['authorization_code', null]], [[null]]])(
    'oauth_clients.grant_types refuses %j',
    async (grantTypes) => {
      await expectViolation(
        insertClient(db, { grantTypes: grantTypes as never }),
        'check',
        'oauth_clients_grant_types_check',
      );
    },
  );

  it.each([[['openid', null]], [[null]]])('consents.scopes refuses %j', async (scopes) => {
    await expectViolation(
      insertConsent(db, await insertTokenParents(), { scopes: scopes as never }),
      'check',
      'consents_scopes_no_null_check',
    );
  });

  it('refuses a NULL element added by an update', async () => {
    const parents = await insertTokenParents();
    const consent = await insertConsent(db, parents);

    await expectViolation(
      db
        .update(oauthClients)
        .set({ redirectUris: sql`array_append(${oauthClients.redirectUris}, NULL)` })
        .where(eq(oauthClients.id, parents.clientId)),
      'check',
      'oauth_clients_redirect_uris_no_null_check',
    );
    await expectViolation(
      db
        .update(consents)
        .set({ scopes: sql`array_append(${consents.scopes}, NULL)` })
        .where(eq(consents.id, consent.id)),
      'check',
      'consents_scopes_no_null_check',
    );
  });

  it('accepts an empty list of post-logout redirect URIs', async () => {
    await expect(insertClient(db, { postLogoutRedirectUris: [] })).resolves.toMatchObject({
      postLogoutRedirectUris: [],
    });
  });

  // array_position() does not search multidimensional arrays: the statement
  // fails with 0A000 instead of a check violation. The row is refused either way.
  it('refuses a two-dimensional array, with an error that is not a check violation', async () => {
    await expectViolation(
      insertClient(db, { allowedScopes: sql`'{{openid,profile}}'::text[]` as never }),
      'featureNotSupported',
    );
  });
});
