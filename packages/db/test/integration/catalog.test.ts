import { sql } from 'drizzle-orm';
import { describe, expect, it } from 'vitest';

import { useDatabase } from './support/harness.js';

// Transcription of specification section 5.2, as amended by sections 4.1 and 6
// of the Phase 0 security review, read back from the PostgreSQL catalog of a
// freshly migrated database. A difference here means the migrations no longer
// implement the specification.

interface TableSpec {
  /** `name type [NOT NULL] [DEFAULT expression]`, in specification order. */
  columns: string[];
  /** Named indexes, excluding those that back a PRIMARY KEY or UNIQUE constraint. */
  indexes: string[];
  /** PRIMARY KEY, UNIQUE and FOREIGN KEY constraints. */
  keys: string[];
  /** Names of the CHECK constraints; the other test files prove what each one refuses. */
  checks: string[];
}

const SPECIFICATION: Record<string, TableSpec> = {
  users: {
    columns: [
      'id uuid NOT NULL',
      'email text NOT NULL',
      'email_verified_at timestamp(3) with time zone',
      'password_hash text NOT NULL',
      'name text NOT NULL',
      'avatar_url text',
      "role text NOT NULL DEFAULT 'user'::text",
      "status text NOT NULL DEFAULT 'active'::text",
      'failed_login_attempts integer NOT NULL DEFAULT 0',
      'locked_until timestamp(3) with time zone',
      'created_at timestamp(3) with time zone NOT NULL DEFAULT now()',
      'updated_at timestamp(3) with time zone NOT NULL DEFAULT now()',
    ],
    indexes: [
      'CREATE UNIQUE INDEX users_email_lower_uidx ON public.users USING btree (lower(email))',
      'CREATE INDEX users_status_idx ON public.users USING btree (status)',
    ],
    keys: ['PRIMARY KEY (id)'],
    checks: [
      'users_failed_login_attempts_check',
      'users_name_check',
      'users_password_hash_check',
      'users_role_check',
      'users_status_check',
    ],
  },

  sessions: {
    columns: [
      'id uuid NOT NULL',
      'user_id uuid NOT NULL',
      'token_hash text NOT NULL',
      'ip_address inet',
      'user_agent text',
      "device_label text NOT NULL DEFAULT 'Appareil inconnu'::text",
      `amr jsonb NOT NULL DEFAULT '["pwd"]'::jsonb`,
      'auth_time timestamp(3) with time zone NOT NULL DEFAULT now()',
      'last_active_at timestamp(3) with time zone NOT NULL DEFAULT now()',
      'expires_at timestamp(3) with time zone NOT NULL',
      'revoked_at timestamp(3) with time zone',
      'created_at timestamp(3) with time zone NOT NULL DEFAULT now()',
    ],
    indexes: [
      'CREATE INDEX sessions_user_active_idx ON public.sessions USING btree (user_id, expires_at) WHERE (revoked_at IS NULL)',
      'CREATE INDEX sessions_expires_idx ON public.sessions USING btree (expires_at)',
    ],
    keys: [
      'PRIMARY KEY (id)',
      'UNIQUE (token_hash)',
      'FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE',
    ],
    checks: ['sessions_token_hash_check'],
  },

  verification_tokens: {
    columns: [
      'id uuid NOT NULL',
      'user_id uuid NOT NULL',
      'type text NOT NULL',
      'token_hash text NOT NULL',
      'target_email text',
      'expires_at timestamp(3) with time zone NOT NULL',
      'consumed_at timestamp(3) with time zone',
      'created_at timestamp(3) with time zone NOT NULL DEFAULT now()',
    ],
    indexes: [
      'CREATE INDEX verification_tokens_user_type_idx ON public.verification_tokens USING btree (user_id, type) WHERE (consumed_at IS NULL)',
      'CREATE INDEX verification_tokens_expires_idx ON public.verification_tokens USING btree (expires_at)',
    ],
    keys: [
      'PRIMARY KEY (id)',
      'UNIQUE (token_hash)',
      'FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE',
    ],
    checks: ['verification_tokens_token_hash_check', 'verification_tokens_type_check'],
  },

  oauth_clients: {
    columns: [
      'id uuid NOT NULL',
      'client_id text NOT NULL',
      'client_secret_hash text',
      'previous_client_secret_hash text',
      'previous_secret_expires_at timestamp(3) with time zone',
      'name text NOT NULL',
      'description text',
      'logo_url text',
      'client_type text NOT NULL',
      'is_first_party boolean NOT NULL DEFAULT false',
      'redirect_uris text[] NOT NULL',
      "post_logout_redirect_uris text[] NOT NULL DEFAULT '{}'::text[]",
      'backchannel_logout_uri text',
      "allowed_scopes text[] NOT NULL DEFAULT ARRAY['openid'::text, 'profile'::text, 'email'::text]",
      "grant_types text[] NOT NULL DEFAULT ARRAY['authorization_code'::text]",
      'require_pkce boolean NOT NULL DEFAULT true',
      'require_consent boolean NOT NULL DEFAULT true',
      "status text NOT NULL DEFAULT 'active'::text",
      'created_by uuid',
      'created_at timestamp(3) with time zone NOT NULL DEFAULT now()',
      'updated_at timestamp(3) with time zone NOT NULL DEFAULT now()',
    ],
    indexes: ['CREATE INDEX oauth_clients_status_idx ON public.oauth_clients USING btree (status)'],
    keys: [
      'PRIMARY KEY (id)',
      'UNIQUE (client_id)',
      'FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE SET NULL',
    ],
    checks: [
      'oauth_clients_allowed_scopes_check',
      'oauth_clients_allowed_scopes_no_null_check',
      'oauth_clients_client_secret_hash_check',
      'oauth_clients_client_type_check',
      // Beyond the literal text of 5.2: see the note in src/schema/oauth-clients.ts.
      'oauth_clients_grant_types_check',
      'oauth_clients_grant_types_no_null_check',
      'oauth_clients_post_logout_redirect_uris_no_null_check',
      'oauth_clients_previous_client_secret_hash_check',
      'oauth_clients_redirect_uris_check',
      'oauth_clients_redirect_uris_no_null_check',
      'oauth_clients_require_consent_check',
      'oauth_clients_require_pkce_check',
      'oauth_clients_secret_matches_type_check',
      'oauth_clients_status_check',
    ],
  },

  authorization_codes: {
    columns: [
      'id uuid NOT NULL',
      'code_hash text NOT NULL',
      'client_id uuid NOT NULL',
      'user_id uuid NOT NULL',
      'session_id uuid NOT NULL',
      'redirect_uri text NOT NULL',
      'scope text NOT NULL',
      'code_challenge text NOT NULL',
      "code_challenge_method text NOT NULL DEFAULT 'S256'::text",
      'nonce text',
      'state text',
      'expires_at timestamp(3) with time zone NOT NULL',
      'consumed_at timestamp(3) with time zone',
      'created_at timestamp(3) with time zone NOT NULL DEFAULT now()',
      'grant_id text',
    ],
    indexes: [
      'CREATE INDEX auth_codes_expires_idx ON public.authorization_codes USING btree (expires_at)',
    ],
    keys: [
      'PRIMARY KEY (id)',
      'UNIQUE (code_hash)',
      'FOREIGN KEY (client_id) REFERENCES oauth_clients(id) ON DELETE CASCADE',
      'FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE',
      'FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE CASCADE',
    ],
    checks: [
      'authorization_codes_code_challenge_check',
      'authorization_codes_code_challenge_method_check',
      'authorization_codes_code_hash_check',
    ],
  },

  refresh_tokens: {
    columns: [
      'id uuid NOT NULL',
      'token_hash text NOT NULL',
      'family_id uuid NOT NULL',
      'parent_token_id uuid',
      'client_id uuid NOT NULL',
      'user_id uuid NOT NULL',
      'session_id uuid',
      'scope text NOT NULL',
      'expires_at timestamp(3) with time zone NOT NULL',
      'rotated_at timestamp(3) with time zone',
      'revoked_at timestamp(3) with time zone',
      'revoked_reason text',
      'created_at timestamp(3) with time zone NOT NULL DEFAULT now()',
    ],
    indexes: [
      'CREATE INDEX refresh_tokens_family_idx ON public.refresh_tokens USING btree (family_id)',
      'CREATE INDEX refresh_tokens_user_client_active_idx ON public.refresh_tokens USING btree (user_id, client_id) WHERE (revoked_at IS NULL)',
      'CREATE INDEX refresh_tokens_session_idx ON public.refresh_tokens USING btree (session_id) WHERE (revoked_at IS NULL)',
    ],
    keys: [
      'PRIMARY KEY (id)',
      'UNIQUE (token_hash)',
      'FOREIGN KEY (parent_token_id) REFERENCES refresh_tokens(id) ON DELETE SET NULL',
      'FOREIGN KEY (client_id) REFERENCES oauth_clients(id) ON DELETE CASCADE',
      'FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE',
      'FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE SET NULL',
    ],
    checks: [
      'refresh_tokens_revoked_at_revoked_reason_check',
      // Beyond the literal text of 5.2: see the note in src/schema/refresh-tokens.ts.
      'refresh_tokens_revoked_reason_check',
      'refresh_tokens_token_hash_check',
    ],
  },

  consents: {
    columns: [
      'id uuid NOT NULL',
      'user_id uuid NOT NULL',
      'client_id uuid NOT NULL',
      'scopes text[] NOT NULL',
      'granted_at timestamp(3) with time zone NOT NULL DEFAULT now()',
      'updated_at timestamp(3) with time zone NOT NULL DEFAULT now()',
      'revoked_at timestamp(3) with time zone',
    ],
    indexes: [
      'CREATE INDEX consents_user_active_idx ON public.consents USING btree (user_id) WHERE (revoked_at IS NULL)',
    ],
    keys: [
      'PRIMARY KEY (id)',
      'UNIQUE (user_id, client_id)',
      'FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE',
      'FOREIGN KEY (client_id) REFERENCES oauth_clients(id) ON DELETE CASCADE',
    ],
    checks: ['consents_scopes_check', 'consents_scopes_no_null_check'],
  },

  signing_keys: {
    columns: [
      'id uuid NOT NULL',
      'kid text NOT NULL',
      "algorithm text NOT NULL DEFAULT 'RS256'::text",
      'public_jwk jsonb NOT NULL',
      'private_key_encrypted text NOT NULL',
      'encryption_key_version integer NOT NULL DEFAULT 1',
      "status text NOT NULL DEFAULT 'next'::text",
      'activated_at timestamp(3) with time zone',
      'expires_at timestamp(3) with time zone',
      'revoked_at timestamp(3) with time zone',
      'created_at timestamp(3) with time zone NOT NULL DEFAULT now()',
    ],
    indexes: [
      "CREATE UNIQUE INDEX signing_keys_one_active_per_alg_uidx ON public.signing_keys USING btree (algorithm) WHERE (status = 'active'::text)",
      'CREATE INDEX signing_keys_status_idx ON public.signing_keys USING btree (status)',
    ],
    keys: ['PRIMARY KEY (id)', 'UNIQUE (kid)'],
    checks: [
      'signing_keys_algorithm_check',
      'signing_keys_private_key_encrypted_check',
      'signing_keys_public_jwk_check',
      'signing_keys_status_check',
    ],
  },

  audit_logs: {
    columns: [
      'id uuid NOT NULL',
      'actor_user_id uuid',
      'target_user_id uuid',
      'client_id text',
      'session_id uuid',
      'event_type text NOT NULL',
      'outcome text NOT NULL',
      'ip_address inet',
      'user_agent text',
      'request_id text NOT NULL',
      "metadata jsonb NOT NULL DEFAULT '{}'::jsonb",
      'created_at timestamp(3) with time zone NOT NULL DEFAULT now()',
    ],
    indexes: [
      'CREATE INDEX audit_logs_created_desc_idx ON public.audit_logs USING btree (created_at DESC, id DESC)',
      'CREATE INDEX audit_logs_actor_idx ON public.audit_logs USING btree (actor_user_id, created_at DESC)',
      'CREATE INDEX audit_logs_target_idx ON public.audit_logs USING btree (target_user_id, created_at DESC)',
      'CREATE INDEX audit_logs_event_idx ON public.audit_logs USING btree (event_type, created_at DESC)',
      'CREATE INDEX audit_logs_client_idx ON public.audit_logs USING btree (client_id, created_at DESC)',
    ],
    // No foreign key: see the note in src/schema/audit-logs.ts.
    keys: ['PRIMARY KEY (id)'],
    checks: ['audit_logs_outcome_check'],
  },

  mfa_factors: {
    columns: [
      'id uuid NOT NULL',
      'user_id uuid NOT NULL',
      'type text NOT NULL',
      "label text NOT NULL DEFAULT 'Authenticator'::text",
      'secret_encrypted text',
      'encryption_key_version integer',
      'credential_id text',
      'public_key bytea',
      'sign_count bigint',
      'verified_at timestamp(3) with time zone',
      'last_used_at timestamp(3) with time zone',
      'disabled_at timestamp(3) with time zone',
      'created_at timestamp(3) with time zone NOT NULL DEFAULT now()',
    ],
    indexes: [
      'CREATE INDEX mfa_factors_user_active_idx ON public.mfa_factors USING btree (user_id, type) WHERE ((disabled_at IS NULL) AND (verified_at IS NOT NULL))',
      'CREATE UNIQUE INDEX mfa_factors_webauthn_cred_uidx ON public.mfa_factors USING btree (credential_id) WHERE (credential_id IS NOT NULL)',
    ],
    keys: ['PRIMARY KEY (id)', 'FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE'],
    checks: ['mfa_factors_type_check'],
  },
};

const db = useDatabase();

async function catalogLines(query: ReturnType<typeof sql>): Promise<string[]> {
  const result = await db.execute<{ line: string }>(query);
  return result.rows.map((row) => row.line);
}

describe('PostgreSQL catalog after migration', () => {
  it('contains exactly the 10 tables of section 5.2', async () => {
    const tables = await catalogLines(sql`
      SELECT tablename AS line FROM pg_tables WHERE schemaname = 'public'
    `);

    expect(tables.toSorted()).toEqual(Object.keys(SPECIFICATION).toSorted());
  });

  describe.each(Object.entries(SPECIFICATION))('%s', (table, spec) => {
    it('has the specified columns, types, nullability and defaults', async () => {
      const columns = await catalogLines(sql`
        SELECT a.attname
          || ' ' || format_type(a.atttypid, a.atttypmod)
          || CASE WHEN a.attnotnull THEN ' NOT NULL' ELSE '' END
          || COALESCE(' DEFAULT ' || pg_get_expr(d.adbin, d.adrelid), '') AS line
        FROM pg_attribute a
        LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
        WHERE a.attrelid = ${`public.${table}`}::regclass AND a.attnum > 0 AND NOT a.attisdropped
        ORDER BY a.attnum
      `);

      expect(columns).toEqual(spec.columns);
    });

    it('has the specified indexes', async () => {
      const indexes = await catalogLines(sql`
        SELECT pg_get_indexdef(i.indexrelid) AS line
        FROM pg_index i
        WHERE i.indrelid = ${`public.${table}`}::regclass
          AND NOT EXISTS (SELECT 1 FROM pg_constraint c WHERE c.conindid = i.indexrelid)
      `);

      expect(indexes.toSorted()).toEqual(spec.indexes.toSorted());
    });

    it('has the specified primary key, unique and foreign key constraints', async () => {
      const keys = await catalogLines(sql`
        SELECT pg_get_constraintdef(c.oid) AS line
        FROM pg_constraint c
        WHERE c.conrelid = ${`public.${table}`}::regclass AND c.contype IN ('p', 'u', 'f')
      `);

      expect(keys.toSorted()).toEqual(spec.keys.toSorted());
    });

    it('has the specified CHECK constraints and no other', async () => {
      const checks = await catalogLines(sql`
        SELECT c.conname AS line
        FROM pg_constraint c
        WHERE c.conrelid = ${`public.${table}`}::regclass AND c.contype = 'c'
        ORDER BY c.conname
      `);

      expect(checks).toEqual(spec.checks);
    });
  });

  it('installs the Phase 1 BEFORE UPDATE OR DELETE trigger on audit_logs', async () => {
    const triggers = await catalogLines(sql`
      SELECT t.tgname || ' ' || pg_get_triggerdef(t.oid) AS line
      FROM pg_trigger t
      WHERE t.tgrelid = 'public.audit_logs'::regclass AND NOT t.tgisinternal
      ORDER BY t.tgname
    `);

    expect(triggers).toEqual([
      'audit_logs_append_only CREATE TRIGGER audit_logs_append_only BEFORE DELETE OR UPDATE ON public.audit_logs FOR EACH ROW EXECUTE FUNCTION audit_logs_reject_mutation()',
    ]);
  });

  it('generates no primary key in SQL: identifiers are UUIDv7 from the application', async () => {
    const defaults = await catalogLines(sql`
      SELECT c.table_name || '.' || c.column_name AS line
      FROM information_schema.columns c
      WHERE c.table_schema = 'public' AND c.column_name = 'id' AND c.column_default IS NOT NULL
    `);

    expect(defaults).toEqual([]);
  });
});
