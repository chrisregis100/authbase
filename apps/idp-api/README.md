# `@authbase/idp-api`

Hono HTTP service for the AuthBase identity provider. This package currently exposes process
liveness and readiness only. Authentication and OIDC routes land in later Phase 1 lots.

```sh
pnpm --filter @authbase/idp-api build
pnpm --filter @authbase/idp-api start
```

The process binds `0.0.0.0:$PORT` (default `4000`), validates the environment with Zod before
listening, and shuts down within 10 seconds on `SIGTERM` / `SIGINT`.

`GET /healthz` is process liveness. `GET /readyz` checks PostgreSQL, Redis and at least one
decryptable `active` signing key.

`X-Forwarded-*` is honored only when `TRUST_PROXY=true` and the direct TCP peer is listed in
`TRUSTED_PROXY_PEERS` (`SEC-16`). See `infra/docker/idp-api.env.example`.
