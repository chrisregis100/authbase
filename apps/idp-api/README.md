# `@authbase/idp-api`

Hono HTTP service for the AuthBase identity provider. Phase 1 currently exposes process
liveness, readiness, and the authentication core (`/api/v1/auth/*`). OIDC routes land in later lots.

```sh
pnpm --filter @authbase/idp-api build
pnpm --filter @authbase/idp-api start
```

The process binds `0.0.0.0:$PORT` (default `4000`), validates the environment with Zod before
listening, and shuts down within 10 seconds on `SIGTERM` / `SIGINT`.

`GET /healthz` is process liveness. `GET /readyz` checks PostgreSQL, Redis and at least one
decryptable `active` signing key.

Authentication endpoints (`POST /api/v1/auth/register|login|logout|verify-email|resend-verification|forgot-password|reset-password`)
require a CSRF token from `GET /api/v1/auth/csrf`. Session cookies follow `SEC-06`. Login lockout
always answers `401 INVALID_CREDENTIALS` (`A26`/`A27`); the lockout alert email is sent out of band
(`A28`). Password reset hashes the new password before revoking sessions (`A27`).

Account endpoints (`/api/v1/account/profile|password|sessions|apps`) require a valid session.
Mutations also require CSRF and the `rl:account_write:user` rate limit.

OIDC interaction endpoints (`/api/v1/interactions/:uid`, login, consent, abort) require a
matching `__Host-authbase_interaction` cookie. Login reuses the auth-core Argon2id and lockout
suite, and the cookie is checked before any password verification. Admin endpoints
(`/api/v1/admin/clients*`, `/api/v1/admin/audit-logs`) require an admin session; mutations also
require CSRF. Confidential client secrets are returned once at creation or rotation.

`X-Forwarded-*` is honored only when `TRUST_PROXY=true` and the direct TCP peer is listed in
`TRUSTED_PROXY_PEERS` (`SEC-16`). See `infra/docker/idp-api.env.example`.
