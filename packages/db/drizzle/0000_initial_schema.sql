CREATE TABLE "users" (
	"id" uuid PRIMARY KEY NOT NULL,
	"email" text NOT NULL,
	"email_verified_at" timestamp with time zone,
	"password_hash" text NOT NULL,
	"name" text NOT NULL,
	"avatar_url" text,
	"role" text DEFAULT 'user' NOT NULL,
	"status" text DEFAULT 'active' NOT NULL,
	"failed_login_attempts" integer DEFAULT 0 NOT NULL,
	"locked_until" timestamp with time zone,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "users_password_hash_check" CHECK ("users"."password_hash" LIKE '$argon2id$v=19$%'),
	CONSTRAINT "users_name_check" CHECK (char_length("users"."name") BETWEEN 1 AND 100),
	CONSTRAINT "users_role_check" CHECK ("users"."role" IN ('user', 'admin')),
	CONSTRAINT "users_status_check" CHECK ("users"."status" IN ('active', 'suspended', 'deleted')),
	CONSTRAINT "users_failed_login_attempts_check" CHECK ("users"."failed_login_attempts" >= 0)
);
--> statement-breakpoint
CREATE TABLE "sessions" (
	"id" uuid PRIMARY KEY NOT NULL,
	"user_id" uuid NOT NULL,
	"token_hash" text NOT NULL,
	"ip_address" "inet",
	"user_agent" text,
	"device_label" text DEFAULT 'Appareil inconnu' NOT NULL,
	"amr" jsonb DEFAULT '["pwd"]'::jsonb NOT NULL,
	"auth_time" timestamp with time zone DEFAULT now() NOT NULL,
	"last_active_at" timestamp with time zone DEFAULT now() NOT NULL,
	"expires_at" timestamp with time zone NOT NULL,
	"revoked_at" timestamp with time zone,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "sessions_token_hash_unique" UNIQUE("token_hash"),
	CONSTRAINT "sessions_token_hash_check" CHECK ("sessions"."token_hash" ~ '^[0-9a-f]{64}$')
);
--> statement-breakpoint
CREATE TABLE "verification_tokens" (
	"id" uuid PRIMARY KEY NOT NULL,
	"user_id" uuid NOT NULL,
	"type" text NOT NULL,
	"token_hash" text NOT NULL,
	"target_email" text,
	"expires_at" timestamp with time zone NOT NULL,
	"consumed_at" timestamp with time zone,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "verification_tokens_token_hash_unique" UNIQUE("token_hash"),
	CONSTRAINT "verification_tokens_type_check" CHECK ("verification_tokens"."type" IN ('email_verification', 'password_reset', 'email_change')),
	CONSTRAINT "verification_tokens_token_hash_check" CHECK ("verification_tokens"."token_hash" ~ '^[0-9a-f]{64}$')
);
--> statement-breakpoint
CREATE TABLE "oauth_clients" (
	"id" uuid PRIMARY KEY NOT NULL,
	"client_id" text NOT NULL,
	"client_secret_hash" text,
	"previous_client_secret_hash" text,
	"previous_secret_expires_at" timestamp with time zone,
	"name" text NOT NULL,
	"description" text,
	"logo_url" text,
	"client_type" text NOT NULL,
	"is_first_party" boolean DEFAULT false NOT NULL,
	"redirect_uris" text[] NOT NULL,
	"post_logout_redirect_uris" text[] DEFAULT '{}'::text[] NOT NULL,
	"backchannel_logout_uri" text,
	"allowed_scopes" text[] DEFAULT ARRAY['openid','profile','email'] NOT NULL,
	"grant_types" text[] DEFAULT ARRAY['authorization_code'] NOT NULL,
	"require_pkce" boolean DEFAULT true NOT NULL,
	"require_consent" boolean DEFAULT true NOT NULL,
	"status" text DEFAULT 'active' NOT NULL,
	"created_by" uuid,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "oauth_clients_client_id_unique" UNIQUE("client_id"),
	CONSTRAINT "oauth_clients_client_type_check" CHECK ("oauth_clients"."client_type" IN ('confidential', 'public')),
	CONSTRAINT "oauth_clients_secret_matches_type_check" CHECK (("oauth_clients"."client_type" = 'confidential' AND "oauth_clients"."client_secret_hash" IS NOT NULL) OR ("oauth_clients"."client_type" = 'public' AND "oauth_clients"."client_secret_hash" IS NULL)),
	CONSTRAINT "oauth_clients_client_secret_hash_check" CHECK ("oauth_clients"."client_secret_hash" ~ '^[0-9a-f]{64}$'),
	CONSTRAINT "oauth_clients_previous_client_secret_hash_check" CHECK ("oauth_clients"."previous_client_secret_hash" ~ '^[0-9a-f]{64}$'),
	CONSTRAINT "oauth_clients_redirect_uris_check" CHECK (cardinality("oauth_clients"."redirect_uris") >= 1),
	CONSTRAINT "oauth_clients_redirect_uris_no_null_check" CHECK (array_position("oauth_clients"."redirect_uris", NULL) IS NULL),
	CONSTRAINT "oauth_clients_post_logout_redirect_uris_no_null_check" CHECK (array_position("oauth_clients"."post_logout_redirect_uris", NULL) IS NULL),
	CONSTRAINT "oauth_clients_allowed_scopes_check" CHECK ("oauth_clients"."allowed_scopes" @> ARRAY['openid']),
	CONSTRAINT "oauth_clients_allowed_scopes_no_null_check" CHECK (array_position("oauth_clients"."allowed_scopes", NULL) IS NULL),
	CONSTRAINT "oauth_clients_grant_types_check" CHECK ("oauth_clients"."grant_types" <@ ARRAY['authorization_code', 'refresh_token']),
	CONSTRAINT "oauth_clients_grant_types_no_null_check" CHECK (array_position("oauth_clients"."grant_types", NULL) IS NULL),
	CONSTRAINT "oauth_clients_require_pkce_check" CHECK ("oauth_clients"."require_pkce" = true),
	CONSTRAINT "oauth_clients_require_consent_check" CHECK ("oauth_clients"."is_first_party" = true OR "oauth_clients"."require_consent" = true),
	CONSTRAINT "oauth_clients_status_check" CHECK ("oauth_clients"."status" IN ('active', 'disabled'))
);
--> statement-breakpoint
CREATE TABLE "authorization_codes" (
	"id" uuid PRIMARY KEY NOT NULL,
	"code_hash" text NOT NULL,
	"client_id" uuid NOT NULL,
	"user_id" uuid NOT NULL,
	"session_id" uuid NOT NULL,
	"redirect_uri" text NOT NULL,
	"scope" text NOT NULL,
	"code_challenge" text NOT NULL,
	"code_challenge_method" text DEFAULT 'S256' NOT NULL,
	"nonce" text,
	"state" text,
	"expires_at" timestamp with time zone NOT NULL,
	"consumed_at" timestamp with time zone,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "authorization_codes_code_hash_unique" UNIQUE("code_hash"),
	CONSTRAINT "authorization_codes_code_hash_check" CHECK ("authorization_codes"."code_hash" ~ '^[0-9a-f]{64}$'),
	CONSTRAINT "authorization_codes_code_challenge_check" CHECK ("authorization_codes"."code_challenge" ~ '^[A-Za-z0-9_-]{43}$'),
	CONSTRAINT "authorization_codes_code_challenge_method_check" CHECK ("authorization_codes"."code_challenge_method" = 'S256')
);
--> statement-breakpoint
CREATE TABLE "refresh_tokens" (
	"id" uuid PRIMARY KEY NOT NULL,
	"token_hash" text NOT NULL,
	"family_id" uuid NOT NULL,
	"parent_token_id" uuid,
	"client_id" uuid NOT NULL,
	"user_id" uuid NOT NULL,
	"session_id" uuid,
	"scope" text NOT NULL,
	"expires_at" timestamp with time zone NOT NULL,
	"rotated_at" timestamp with time zone,
	"revoked_at" timestamp with time zone,
	"revoked_reason" text,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "refresh_tokens_token_hash_unique" UNIQUE("token_hash"),
	CONSTRAINT "refresh_tokens_token_hash_check" CHECK ("refresh_tokens"."token_hash" ~ '^[0-9a-f]{64}$'),
	CONSTRAINT "refresh_tokens_revoked_reason_check" CHECK ("refresh_tokens"."revoked_reason" IN ('logout', 'session_revoked', 'reuse_detected', 'code_reuse_detected', 'user_consent_revoked', 'password_reset', 'password_changed', 'admin_revoked', 'client_revoked')),
	CONSTRAINT "refresh_tokens_revoked_at_revoked_reason_check" CHECK (("refresh_tokens"."revoked_at" IS NULL) = ("refresh_tokens"."revoked_reason" IS NULL))
);
--> statement-breakpoint
CREATE TABLE "consents" (
	"id" uuid PRIMARY KEY NOT NULL,
	"user_id" uuid NOT NULL,
	"client_id" uuid NOT NULL,
	"scopes" text[] NOT NULL,
	"granted_at" timestamp with time zone DEFAULT now() NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL,
	"revoked_at" timestamp with time zone,
	CONSTRAINT "consents_user_id_client_id_unique" UNIQUE("user_id","client_id"),
	CONSTRAINT "consents_scopes_check" CHECK (cardinality("consents"."scopes") >= 1),
	CONSTRAINT "consents_scopes_no_null_check" CHECK (array_position("consents"."scopes", NULL) IS NULL)
);
--> statement-breakpoint
CREATE TABLE "signing_keys" (
	"id" uuid PRIMARY KEY NOT NULL,
	"kid" text NOT NULL,
	"algorithm" text DEFAULT 'RS256' NOT NULL,
	"public_jwk" jsonb NOT NULL,
	"private_key_encrypted" text NOT NULL,
	"encryption_key_version" integer DEFAULT 1 NOT NULL,
	"status" text DEFAULT 'next' NOT NULL,
	"activated_at" timestamp with time zone,
	"expires_at" timestamp with time zone,
	"revoked_at" timestamp with time zone,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "signing_keys_kid_unique" UNIQUE("kid"),
	CONSTRAINT "signing_keys_algorithm_check" CHECK ("signing_keys"."algorithm" IN ('RS256', 'ES256')),
	CONSTRAINT "signing_keys_public_jwk_check" CHECK (jsonb_typeof("signing_keys"."public_jwk") = 'object' AND "signing_keys"."public_jwk" - ARRAY['kty','kid','alg','use','n','e','crv','x','y'] = '{}'::jsonb AND ("signing_keys"."public_jwk"->>'kid') IS NOT DISTINCT FROM "signing_keys"."kid" AND ("signing_keys"."public_jwk"->>'alg') IS NOT DISTINCT FROM "signing_keys"."algorithm"),
	CONSTRAINT "signing_keys_private_key_encrypted_check" CHECK ("signing_keys"."private_key_encrypted" ~ '^v[1-9][0-9]*:[A-Za-z0-9_-]{16}:[A-Za-z0-9_-]{22}:[A-Za-z0-9_-]+$' AND split_part("signing_keys"."private_key_encrypted", ':', 1) = 'v' || "signing_keys"."encryption_key_version"),
	CONSTRAINT "signing_keys_status_check" CHECK ("signing_keys"."status" IN ('next', 'active', 'verify_only', 'revoked'))
);
--> statement-breakpoint
CREATE TABLE "audit_logs" (
	"id" uuid PRIMARY KEY NOT NULL,
	"actor_user_id" uuid,
	"target_user_id" uuid,
	"client_id" uuid,
	"session_id" uuid,
	"event_type" text NOT NULL,
	"outcome" text NOT NULL,
	"ip_address" "inet",
	"user_agent" text,
	"request_id" text NOT NULL,
	"metadata" jsonb DEFAULT '{}'::jsonb NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "audit_logs_outcome_check" CHECK ("audit_logs"."outcome" IN ('success', 'failure', 'denied'))
);
--> statement-breakpoint
CREATE TABLE "mfa_factors" (
	"id" uuid PRIMARY KEY NOT NULL,
	"user_id" uuid NOT NULL,
	"type" text NOT NULL,
	"label" text DEFAULT 'Authenticator' NOT NULL,
	"secret_encrypted" text,
	"encryption_key_version" integer,
	"credential_id" text,
	"public_key" "bytea",
	"sign_count" bigint,
	"verified_at" timestamp with time zone,
	"last_used_at" timestamp with time zone,
	"disabled_at" timestamp with time zone,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "mfa_factors_type_check" CHECK ("mfa_factors"."type" IN ('totp', 'recovery_codes', 'webauthn'))
);
--> statement-breakpoint
ALTER TABLE "sessions" ADD CONSTRAINT "sessions_user_id_users_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."users"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "verification_tokens" ADD CONSTRAINT "verification_tokens_user_id_users_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."users"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "oauth_clients" ADD CONSTRAINT "oauth_clients_created_by_users_id_fk" FOREIGN KEY ("created_by") REFERENCES "public"."users"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "authorization_codes" ADD CONSTRAINT "authorization_codes_client_id_oauth_clients_id_fk" FOREIGN KEY ("client_id") REFERENCES "public"."oauth_clients"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "authorization_codes" ADD CONSTRAINT "authorization_codes_user_id_users_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."users"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "authorization_codes" ADD CONSTRAINT "authorization_codes_session_id_sessions_id_fk" FOREIGN KEY ("session_id") REFERENCES "public"."sessions"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "refresh_tokens" ADD CONSTRAINT "refresh_tokens_parent_token_id_refresh_tokens_id_fk" FOREIGN KEY ("parent_token_id") REFERENCES "public"."refresh_tokens"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "refresh_tokens" ADD CONSTRAINT "refresh_tokens_client_id_oauth_clients_id_fk" FOREIGN KEY ("client_id") REFERENCES "public"."oauth_clients"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "refresh_tokens" ADD CONSTRAINT "refresh_tokens_user_id_users_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."users"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "refresh_tokens" ADD CONSTRAINT "refresh_tokens_session_id_sessions_id_fk" FOREIGN KEY ("session_id") REFERENCES "public"."sessions"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "consents" ADD CONSTRAINT "consents_user_id_users_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."users"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "consents" ADD CONSTRAINT "consents_client_id_oauth_clients_id_fk" FOREIGN KEY ("client_id") REFERENCES "public"."oauth_clients"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "audit_logs" ADD CONSTRAINT "audit_logs_actor_user_id_users_id_fk" FOREIGN KEY ("actor_user_id") REFERENCES "public"."users"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "audit_logs" ADD CONSTRAINT "audit_logs_target_user_id_users_id_fk" FOREIGN KEY ("target_user_id") REFERENCES "public"."users"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "audit_logs" ADD CONSTRAINT "audit_logs_client_id_oauth_clients_id_fk" FOREIGN KEY ("client_id") REFERENCES "public"."oauth_clients"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "audit_logs" ADD CONSTRAINT "audit_logs_session_id_sessions_id_fk" FOREIGN KEY ("session_id") REFERENCES "public"."sessions"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "mfa_factors" ADD CONSTRAINT "mfa_factors_user_id_users_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."users"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
CREATE UNIQUE INDEX "users_email_lower_uidx" ON "users" USING btree (lower("email"));--> statement-breakpoint
CREATE INDEX "users_status_idx" ON "users" USING btree ("status");--> statement-breakpoint
CREATE INDEX "sessions_user_active_idx" ON "sessions" USING btree ("user_id","expires_at") WHERE "sessions"."revoked_at" IS NULL;--> statement-breakpoint
CREATE INDEX "sessions_expires_idx" ON "sessions" USING btree ("expires_at");--> statement-breakpoint
CREATE INDEX "verification_tokens_user_type_idx" ON "verification_tokens" USING btree ("user_id","type") WHERE "verification_tokens"."consumed_at" IS NULL;--> statement-breakpoint
CREATE INDEX "verification_tokens_expires_idx" ON "verification_tokens" USING btree ("expires_at");--> statement-breakpoint
CREATE INDEX "oauth_clients_status_idx" ON "oauth_clients" USING btree ("status");--> statement-breakpoint
CREATE INDEX "auth_codes_expires_idx" ON "authorization_codes" USING btree ("expires_at");--> statement-breakpoint
CREATE INDEX "refresh_tokens_family_idx" ON "refresh_tokens" USING btree ("family_id");--> statement-breakpoint
CREATE INDEX "refresh_tokens_user_client_active_idx" ON "refresh_tokens" USING btree ("user_id","client_id") WHERE "refresh_tokens"."revoked_at" IS NULL;--> statement-breakpoint
CREATE INDEX "refresh_tokens_session_idx" ON "refresh_tokens" USING btree ("session_id") WHERE "refresh_tokens"."revoked_at" IS NULL;--> statement-breakpoint
CREATE INDEX "consents_user_active_idx" ON "consents" USING btree ("user_id") WHERE "consents"."revoked_at" IS NULL;--> statement-breakpoint
CREATE UNIQUE INDEX "signing_keys_one_active_per_alg_uidx" ON "signing_keys" USING btree ("algorithm") WHERE "signing_keys"."status" = 'active';--> statement-breakpoint
CREATE INDEX "signing_keys_status_idx" ON "signing_keys" USING btree ("status");--> statement-breakpoint
CREATE INDEX "audit_logs_created_desc_idx" ON "audit_logs" USING btree ("created_at" DESC NULLS FIRST,"id" DESC NULLS FIRST);--> statement-breakpoint
CREATE INDEX "audit_logs_actor_idx" ON "audit_logs" USING btree ("actor_user_id","created_at" DESC NULLS FIRST);--> statement-breakpoint
CREATE INDEX "audit_logs_target_idx" ON "audit_logs" USING btree ("target_user_id","created_at" DESC NULLS FIRST);--> statement-breakpoint
CREATE INDEX "audit_logs_event_idx" ON "audit_logs" USING btree ("event_type","created_at" DESC NULLS FIRST);--> statement-breakpoint
CREATE INDEX "audit_logs_client_idx" ON "audit_logs" USING btree ("client_id","created_at" DESC NULLS FIRST);--> statement-breakpoint
CREATE INDEX "mfa_factors_user_active_idx" ON "mfa_factors" USING btree ("user_id","type") WHERE "mfa_factors"."disabled_at" IS NULL AND "mfa_factors"."verified_at" IS NOT NULL;--> statement-breakpoint
CREATE UNIQUE INDEX "mfa_factors_webauthn_cred_uidx" ON "mfa_factors" USING btree ("credential_id") WHERE "mfa_factors"."credential_id" IS NOT NULL;