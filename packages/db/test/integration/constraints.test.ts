import { eq, sql } from 'drizzle-orm';
import { describe, expect, it } from 'vitest';

import {
  AUDIT_LOG_OUTCOMES,
  MFA_FACTOR_TYPES,
  OAUTH_CLIENT_STATUSES,
  OAUTH_GRANT_TYPES,
  REFRESH_TOKEN_REVOKED_REASONS,
  SIGNING_KEY_ALGORITHMS,
  SIGNING_KEY_STATUSES,
  USER_ROLES,
  USER_STATUSES,
  VERIFICATION_TOKEN_TYPES,
  newId,
  oauthClients,
  refreshTokens,
  signingKeys,
  users,
} from '../../src/index.js';

import {
  clientSecretDigest,
  hexDigest,
  insertAuditLog,
  insertAuthorizationCode,
  insertClient,
  insertConsent,
  insertMfaFactor,
  insertRefreshToken,
  insertSession,
  insertSigningKey,
  insertUser,
  insertVerificationToken,
} from './support/fixtures.js';
import { expectViolation, useDatabase } from './support/harness.js';

const db = useDatabase();

async function insertCodeParents() {
  const user = await insertUser(db);
  const session = await insertSession(db, user.id);
  const client = await insertClient(db);
  return { clientId: client.id, userId: user.id, sessionId: session.id };
}

async function insertTokenParents() {
  const user = await insertUser(db);
  const client = await insertClient(db);
  return { clientId: client.id, userId: user.id };
}

describe('users', () => {
  it('refuses two emails that differ only by case', async () => {
    await insertUser(db, { email: 'alice@example.test' });

    await expectViolation(
      insertUser(db, { email: 'Alice@Example.TEST' }),
      'unique',
      'users_email_lower_uidx',
    );
  });

  it('refuses to rename an account to the email of another one, whatever the case', async () => {
    await insertUser(db, { email: 'alice@example.test' });
    const bob = await insertUser(db, { email: 'bob@example.test' });

    await expectViolation(
      db.update(users).set({ email: 'ALICE@example.test' }).where(eq(users.id, bob.id)),
      'unique',
      'users_email_lower_uidx',
    );
  });

  it.each(USER_ROLES)('accepts the role %s', async (role) => {
    await expect(insertUser(db, { role })).resolves.toMatchObject({ role });
  });

  it.each(['superadmin', 'Admin', ''])('refuses the role "%s"', async (role) => {
    await expectViolation(insertUser(db, { role: role as never }), 'check', 'users_role_check');
  });

  it.each(USER_STATUSES)('accepts the status %s', async (status) => {
    await expect(insertUser(db, { status })).resolves.toMatchObject({ status });
  });

  it('refuses a status outside the enumeration', async () => {
    await expectViolation(
      insertUser(db, { status: 'banned' as never }),
      'check',
      'users_status_check',
    );
  });

  it('refuses to promote an account to an unknown role', async () => {
    const user = await insertUser(db);

    await expectViolation(
      db
        .update(users)
        .set({ role: 'owner' as never })
        .where(eq(users.id, user.id)),
      'check',
      'users_role_check',
    );
  });

  it.each([1, 100])('accepts a name of %i characters', async (length) => {
    await expect(insertUser(db, { name: 'x'.repeat(length) })).resolves.toBeDefined();
  });

  it.each([0, 101])('refuses a name of %i characters', async (length) => {
    await expectViolation(
      insertUser(db, { name: 'x'.repeat(length) }),
      'check',
      'users_name_check',
    );
  });

  it('refuses a negative count of failed logins', async () => {
    await expectViolation(
      insertUser(db, { failedLoginAttempts: -1 }),
      'check',
      'users_failed_login_attempts_check',
    );
  });
});

describe('sessions', () => {
  it('refuses a token hash that is already stored', async () => {
    const user = await insertUser(db);
    const tokenHash = hexDigest();
    await insertSession(db, user.id, { tokenHash });

    await expectViolation(
      insertSession(db, user.id, { tokenHash }),
      'unique',
      'sessions_token_hash_unique',
    );
  });
});

describe('verification_tokens', () => {
  it.each(VERIFICATION_TOKEN_TYPES)('accepts the type %s', async (type) => {
    const user = await insertUser(db);

    await expect(insertVerificationToken(db, user.id, { type })).resolves.toMatchObject({ type });
  });

  it('refuses a type outside the enumeration', async () => {
    const user = await insertUser(db);

    await expectViolation(
      insertVerificationToken(db, user.id, { type: 'magic_link' as never }),
      'check',
      'verification_tokens_type_check',
    );
  });

  it('refuses a token hash that is already stored', async () => {
    const user = await insertUser(db);
    const tokenHash = hexDigest();
    await insertVerificationToken(db, user.id, { tokenHash });

    await expectViolation(
      insertVerificationToken(db, user.id, { tokenHash, type: 'password_reset' }),
      'unique',
      'verification_tokens_token_hash_unique',
    );
  });
});

describe('oauth_clients', () => {
  it('accepts a confidential client with a secret hash and a public client without', async () => {
    await expect(insertClient(db)).resolves.toMatchObject({ clientType: 'confidential' });
    await expect(
      insertClient(db, { clientType: 'public', clientSecretHash: null }),
    ).resolves.toMatchObject({ clientType: 'public', clientSecretHash: null });
  });

  it('refuses a confidential client without a secret hash', async () => {
    await expectViolation(
      insertClient(db, { clientType: 'confidential', clientSecretHash: null }),
      'check',
      'oauth_clients_secret_matches_type_check',
    );
  });

  it('refuses a public client with a secret hash', async () => {
    await expectViolation(
      insertClient(db, { clientType: 'public', clientSecretHash: clientSecretDigest() }),
      'check',
      'oauth_clients_secret_matches_type_check',
    );
  });

  it('refuses to clear the secret hash of a confidential client', async () => {
    const client = await insertClient(db);

    await expectViolation(
      db.update(oauthClients).set({ clientSecretHash: null }).where(eq(oauthClients.id, client.id)),
      'check',
      'oauth_clients_secret_matches_type_check',
    );
  });

  it('refuses a client type outside the enumeration', async () => {
    await expectViolation(
      insertClient(db, { clientType: 'native' as never }),
      'check',
      'oauth_clients_client_type_check',
    );
  });

  it('refuses require_pkce = false on insert', async () => {
    await expectViolation(
      insertClient(db, { requirePkce: false }),
      'check',
      'oauth_clients_require_pkce_check',
    );
  });

  it('refuses require_pkce = false on update, for confidential and public clients', async () => {
    const confidential = await insertClient(db);
    const publicClient = await insertClient(db, { clientType: 'public', clientSecretHash: null });

    for (const client of [confidential, publicClient]) {
      await expectViolation(
        db.update(oauthClients).set({ requirePkce: false }).where(eq(oauthClients.id, client.id)),
        'check',
        'oauth_clients_require_pkce_check',
      );
    }
  });

  it('refuses a third-party client that skips consent', async () => {
    await expectViolation(
      insertClient(db, { isFirstParty: false, requireConsent: false }),
      'check',
      'oauth_clients_require_consent_check',
    );
  });

  it('refuses to demote a first-party client that skips consent to third-party', async () => {
    const client = await insertClient(db, { isFirstParty: true, requireConsent: false });

    await expectViolation(
      db.update(oauthClients).set({ isFirstParty: false }).where(eq(oauthClients.id, client.id)),
      'check',
      'oauth_clients_require_consent_check',
    );
  });

  it('accepts a first-party client with or without consent', async () => {
    await expect(
      insertClient(db, { isFirstParty: true, requireConsent: false }),
    ).resolves.toMatchObject({ isFirstParty: true, requireConsent: false });
    await expect(
      insertClient(db, { isFirstParty: true, requireConsent: true }),
    ).resolves.toMatchObject({ isFirstParty: true, requireConsent: true });
  });

  it('refuses a client without redirect URI', async () => {
    await expectViolation(
      insertClient(db, { redirectUris: [] }),
      'check',
      'oauth_clients_redirect_uris_check',
    );
  });

  it.each([[[]], [['profile', 'email']], [['OpenID']]])(
    'refuses allowed scopes %j, which lack openid',
    async (allowedScopes) => {
      await expectViolation(
        insertClient(db, { allowedScopes }),
        'check',
        'oauth_clients_allowed_scopes_check',
      );
    },
  );

  it('refuses allowed scopes that lack openid but hold a NULL element', async () => {
    await expectViolation(
      db.execute(sql`
        INSERT INTO oauth_clients (id, client_id, name, client_type, redirect_uris, allowed_scopes)
        VALUES (${newId()}, 'ab_cli_null_scope', 'Null scope', 'public',
          ARRAY['https://rp.example.test/callback'], ARRAY[NULL, 'profile'])
      `),
      'check',
      'oauth_clients_allowed_scopes_check',
    );
  });

  it('accepts every grant type of the enumeration', async () => {
    await expect(insertClient(db, { grantTypes: [...OAUTH_GRANT_TYPES] })).resolves.toMatchObject({
      grantTypes: ['authorization_code', 'refresh_token'],
    });
  });

  it.each([
    [['implicit']],
    [['authorization_code', 'password']],
    [['client_credentials']],
    [['Authorization_Code']],
  ])('refuses the grant types %j', async (grantTypes) => {
    await expectViolation(
      insertClient(db, { grantTypes: grantTypes as never }),
      'check',
      'oauth_clients_grant_types_check',
    );
  });

  it.each(OAUTH_CLIENT_STATUSES)('accepts the status %s', async (status) => {
    await expect(insertClient(db, { status })).resolves.toMatchObject({ status });
  });

  it('refuses a status outside the enumeration', async () => {
    await expectViolation(
      insertClient(db, { status: 'archived' as never }),
      'check',
      'oauth_clients_status_check',
    );
  });

  it('refuses a public client_id that is already registered', async () => {
    await insertClient(db, { clientId: 'ab_cli_duplicate' });

    await expectViolation(
      insertClient(db, { clientId: 'ab_cli_duplicate' }),
      'unique',
      'oauth_clients_client_id_unique',
    );
  });
});

describe('authorization_codes', () => {
  it('stores S256 as the PKCE method by default', async () => {
    const code = await insertAuthorizationCode(db, await insertCodeParents());

    expect(code.codeChallengeMethod).toBe('S256');
  });

  it.each(['plain', 's256', 'S512', ''])('refuses the PKCE method "%s"', async (method) => {
    await expectViolation(
      insertAuthorizationCode(db, await insertCodeParents(), {
        codeChallengeMethod: method as never,
      }),
      'check',
      'authorization_codes_code_challenge_method_check',
    );
  });

  it('refuses a code without PKCE challenge', async () => {
    await expectViolation(
      insertAuthorizationCode(db, await insertCodeParents(), { codeChallenge: null as never }),
      'notNull',
    );
  });

  it('refuses a code hash that is already stored', async () => {
    const parents = await insertCodeParents();
    const codeHash = hexDigest();
    await insertAuthorizationCode(db, parents, { codeHash });

    await expectViolation(
      insertAuthorizationCode(db, parents, { codeHash }),
      'unique',
      'authorization_codes_code_hash_unique',
    );
  });
});

describe('refresh_tokens', () => {
  it.each(REFRESH_TOKEN_REVOKED_REASONS)('accepts the revocation reason %s', async (reason) => {
    await expect(
      insertRefreshToken(db, await insertTokenParents(), {
        revokedAt: new Date(),
        revokedReason: reason,
      }),
    ).resolves.toMatchObject({ revokedReason: reason });
  });

  it('knows the nine revocation reasons of the security review', () => {
    expect(REFRESH_TOKEN_REVOKED_REASONS).toEqual([
      'logout',
      'session_revoked',
      'reuse_detected',
      'code_reuse_detected',
      'user_consent_revoked',
      'password_reset',
      'password_changed',
      'admin_revoked',
      'client_revoked',
    ]);
  });

  it('accepts a live token, which has neither revocation date nor reason', async () => {
    await expect(insertRefreshToken(db, await insertTokenParents())).resolves.toMatchObject({
      revokedAt: null,
      revokedReason: null,
    });
  });

  // The enumeration alone lets this row through: `NULL IN (...)` is NULL, not false.
  it('refuses a revoked token without reason', async () => {
    await expectViolation(
      insertRefreshToken(db, await insertTokenParents(), {
        revokedAt: new Date(),
        revokedReason: null,
      }),
      'check',
      'refresh_tokens_revoked_at_revoked_reason_check',
    );
  });

  it('refuses a reason on a token that is not revoked', async () => {
    await expectViolation(
      insertRefreshToken(db, await insertTokenParents(), {
        revokedAt: null,
        revokedReason: 'logout',
      }),
      'check',
      'refresh_tokens_revoked_at_revoked_reason_check',
    );
  });

  it('refuses to revoke a stored token without saying why, and to clear either half afterwards', async () => {
    const token = await insertRefreshToken(db, await insertTokenParents());
    const stored = eq(refreshTokens.id, token.id);

    await expectViolation(
      db.update(refreshTokens).set({ revokedAt: new Date() }).where(stored),
      'check',
      'refresh_tokens_revoked_at_revoked_reason_check',
    );
    await db
      .update(refreshTokens)
      .set({ revokedAt: new Date(), revokedReason: 'reuse_detected' })
      .where(stored);
    await expectViolation(
      db.update(refreshTokens).set({ revokedReason: null }).where(stored),
      'check',
      'refresh_tokens_revoked_at_revoked_reason_check',
    );
    await expectViolation(
      db.update(refreshTokens).set({ revokedAt: null }).where(stored),
      'check',
      'refresh_tokens_revoked_at_revoked_reason_check',
    );
  });

  it('refuses a revocation reason outside the enumeration', async () => {
    await expectViolation(
      insertRefreshToken(db, await insertTokenParents(), {
        revokedAt: new Date(),
        revokedReason: 'expired' as never,
      }),
      'check',
      'refresh_tokens_revoked_reason_check',
    );
  });

  it('refuses a token hash that is already stored', async () => {
    const parents = await insertTokenParents();
    const tokenHash = hexDigest();
    await insertRefreshToken(db, parents, { tokenHash });

    await expectViolation(
      insertRefreshToken(db, parents, { tokenHash }),
      'unique',
      'refresh_tokens_token_hash_unique',
    );
  });
});

describe('consents', () => {
  it('refuses a second consent for the same user and client, even after revocation', async () => {
    const parents = await insertTokenParents();
    await insertConsent(db, parents, { revokedAt: new Date() });

    await expectViolation(
      insertConsent(db, parents),
      'unique',
      'consents_user_id_client_id_unique',
    );
  });

  it('refuses a consent without scope', async () => {
    await expectViolation(
      insertConsent(db, await insertTokenParents(), { scopes: [] }),
      'check',
      'consents_scopes_check',
    );
  });
});

describe('signing_keys', () => {
  it('refuses a second active key for the same algorithm', async () => {
    await insertSigningKey(db, { algorithm: 'RS256', status: 'active' });

    await expectViolation(
      insertSigningKey(db, { algorithm: 'RS256', status: 'active' }),
      'unique',
      'signing_keys_one_active_per_alg_uidx',
    );
  });

  it('refuses to promote a key while another key of the same algorithm is active', async () => {
    await insertSigningKey(db, { algorithm: 'ES256', status: 'active' });
    const next = await insertSigningKey(db, { algorithm: 'ES256', status: 'next' });

    await expectViolation(
      db.update(signingKeys).set({ status: 'active' }).where(eq(signingKeys.id, next.id)),
      'unique',
      'signing_keys_one_active_per_alg_uidx',
    );
  });

  it('accepts a rotation that retires the active key and promotes the next one in one transaction', async () => {
    const current = await insertSigningKey(db, { status: 'active' });
    const next = await insertSigningKey(db, { status: 'next' });

    await db.transaction(async (tx) => {
      await tx
        .update(signingKeys)
        .set({ status: 'verify_only' })
        .where(eq(signingKeys.id, current.id));
      await tx.update(signingKeys).set({ status: 'active' }).where(eq(signingKeys.id, next.id));
    });

    const active = await db.select().from(signingKeys).where(eq(signingKeys.status, 'active'));
    expect(active.map((key) => key.id)).toEqual([next.id]);
  });

  it('accepts one active key per algorithm', async () => {
    await insertSigningKey(db, { algorithm: 'RS256', status: 'active' });

    await expect(
      insertSigningKey(db, { algorithm: 'ES256', status: 'active' }),
    ).resolves.toMatchObject({ algorithm: 'ES256', status: 'active' });
  });

  it.each(['next', 'verify_only', 'revoked'] as const)(
    'accepts several %s keys for the same algorithm',
    async (status) => {
      await insertSigningKey(db, { status });

      await expect(insertSigningKey(db, { status })).resolves.toMatchObject({ status });
    },
  );

  it.each(SIGNING_KEY_ALGORITHMS)('accepts the algorithm %s', async (algorithm) => {
    await expect(insertSigningKey(db, { algorithm })).resolves.toMatchObject({ algorithm });
  });

  it.each(['HS256', 'none', 'EdDSA', 'rs256'])('refuses the algorithm "%s"', async (algorithm) => {
    await expectViolation(
      insertSigningKey(db, { algorithm: algorithm as never }),
      'check',
      'signing_keys_algorithm_check',
    );
  });

  it.each(SIGNING_KEY_STATUSES)('accepts the status %s', async (status) => {
    await expect(insertSigningKey(db, { status })).resolves.toMatchObject({ status });
  });

  it('refuses a status outside the enumeration', async () => {
    await expectViolation(
      insertSigningKey(db, { status: 'retired' as never }),
      'check',
      'signing_keys_status_check',
    );
  });

  it('refuses a kid that is already stored', async () => {
    await insertSigningKey(db, { kid: 'ab_k_20261225_duplicate' });

    await expectViolation(
      insertSigningKey(db, { kid: 'ab_k_20261225_duplicate' }),
      'unique',
      'signing_keys_kid_unique',
    );
  });
});

describe('audit_logs', () => {
  it.each(AUDIT_LOG_OUTCOMES)('accepts the outcome %s', async (outcome) => {
    await expect(insertAuditLog(db, { outcome })).resolves.toMatchObject({ outcome });
  });

  it('refuses an outcome outside the enumeration', async () => {
    await expectViolation(
      insertAuditLog(db, { outcome: 'error' as never }),
      'check',
      'audit_logs_outcome_check',
    );
  });
});

describe('mfa_factors', () => {
  it.each(MFA_FACTOR_TYPES)('accepts the type %s', async (type) => {
    const user = await insertUser(db);

    await expect(insertMfaFactor(db, user.id, { type })).resolves.toMatchObject({ type });
  });

  it('refuses a type outside the enumeration', async () => {
    const user = await insertUser(db);

    await expectViolation(
      insertMfaFactor(db, user.id, { type: 'sms' as never }),
      'check',
      'mfa_factors_type_check',
    );
  });

  it('refuses a WebAuthn credential identifier that is already registered', async () => {
    const alice = await insertUser(db);
    const bob = await insertUser(db);
    await insertMfaFactor(db, alice.id, { type: 'webauthn', credentialId: 'credential-1' });

    await expectViolation(
      insertMfaFactor(db, bob.id, { type: 'webauthn', credentialId: 'credential-1' }),
      'unique',
      'mfa_factors_webauthn_cred_uidx',
    );
  });

  it('accepts several factors without WebAuthn credential identifier', async () => {
    const user = await insertUser(db);
    await insertMfaFactor(db, user.id, { type: 'totp' });

    await expect(insertMfaFactor(db, user.id, { type: 'recovery_codes' })).resolves.toMatchObject({
      credentialId: null,
    });
  });
});
