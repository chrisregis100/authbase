# Phase 1 conformance and Playwright E2E

These commands match `package.json` and `.github/workflows/ci.yml` on current `main`. Both suites
need a live stack: PostgreSQL, Redis and Mailpit. They do not start that stack themselves.

Throwaway seed accounts (inserted by `pnpm db:seed`):

| Role  | Email                  | Password                      |
| :---- | :--------------------- | :---------------------------- |
| admin | `admin@authbase.local` | `authbase-admin-dev-password` |
| user  | `user@authbase.local`  | `authbase-user-dev-password`  |

## Prepare the database

```sh
pnpm install
pnpm build
pnpm db:migrate
pnpm db:seed
```

`pnpm db:migrate` and `pnpm db:seed` use `DATABASE_URL`, or the local Compose URL when it is unset.
`seed` is refused when `NODE_ENV=production`.

## OIDC conformance

Root script: `pnpm test:conformance` (`@authbase/oidc-conformance`). The suite is skipped unless
`AUTHBASE_CONFORMANCE=1`.

CI starts only `apps/idp-api` through `tests/e2e/scripts/start-stack.mjs` (no `--e2e` flag), with
issuer `http://127.0.0.1:4000`. Local equivalent, after migrate and seed:

```sh
mkdir -p test-results/stack-logs
node tests/e2e/scripts/start-stack.mjs > test-results/stack-logs/start-stack.log 2>&1 &
echo $! > test-results/stack-logs/start-stack.pid

# wait until ready
for i in $(seq 1 90); do
  if curl --fail --silent http://127.0.0.1:4000/readyz >/dev/null; then
    break
  fi
  sleep 1
done

AUTHBASE_CONFORMANCE=1 \
AUTHBASE_IDP_ORIGIN=http://127.0.0.1:4000 \
AUTHBASE_PUBLIC_ORIGIN=http://127.0.0.1:4000 \
AUTHBASE_MAILPIT_ORIGIN=http://127.0.0.1:8025 \
AUTHBASE_IDP_LOG_FILE="$PWD/test-results/stack-logs/idp-api.log" \
pnpm test:conformance

kill "$(cat test-results/stack-logs/start-stack.pid)"
```

Defaults when the origin variables are unset: IdP `http://127.0.0.1:4000`, Mailpit
`http://127.0.0.1:8025`, Redis `redis://127.0.0.1:6379`.

The suite covers discovery 3.1, public JWKS, authorize + PKCE + userinfo + refresh + RP logout,
and the Phase 1 negatives: PKCE absent/`plain`, replayed code, CSRF `403`, `X-Frame-Options` /
`no-store`, private URI scheme, `scope` without `openid` → `invalid_scope`,
`response_mode=fragment` → `unsupported_response_mode`, `X-Forwarded-For` from an unlisted peer
ignored, lockout `401` + A28 email, pino redaction.

## Playwright E2E

Root script: `pnpm test:e2e` (`@authbase/e2e`). CI starts the dual-app stack with
`node tests/e2e/scripts/start-stack.mjs --e2e`. That mode serves the portal on
`http://localhost:3000` (no Caddy) and both demo apps on `:3001` and `:3002`.

```sh
pnpm --filter @authbase/e2e exec playwright install --with-deps chromium

mkdir -p test-results/stack-logs
node tests/e2e/scripts/start-stack.mjs --e2e > test-results/stack-logs/start-stack.log 2>&1 &
echo $! > test-results/stack-logs/start-stack.pid

for i in $(seq 1 120); do
  if curl --fail --silent http://localhost:3000/login >/dev/null \
    && curl --fail --silent http://localhost:3001/ >/dev/null \
    && curl --fail --silent http://localhost:3002/ >/dev/null; then
    break
  fi
  sleep 1
done

AUTHBASE_E2E_ORIGIN=http://localhost:3000 \
AUTHBASE_MAILPIT_ORIGIN=http://127.0.0.1:8025 \
pnpm test:e2e

kill "$(cat test-results/stack-logs/start-stack.pid)"
```

Playwright uses Chromium only, one worker, and clears Redis rate-limit keys in global setup
(`REDIS_URL`, default `redis://127.0.0.1:6379`).

Covered flows: register + Mailpit verification, `demo-app-1` login/consent/callback/userinfo/
refresh, first-party `demo-app-2`, `prompt=none` after a grant, `/account/apps`, session revoke,
RP logout, admin console, A28 message on `/login`.

### First-party first visit on current `main`

Spec 8.2 step 2, `FR-OIDC-03` and gate 10.4: after login and consent on `demo-app-1`, the first
visit to `demo-app-2` in the same browser must reach the dashboard with no password prompt and no
consent screen.

On current `main` that first visit still opens `/consent`. Implicit first-party consent is
persisted during the login interaction; when the IdP session already exists, `authorize` skips
login and does not write the grant. After a grant exists, `prompt=none` is silent.

The Playwright test `first-party demo-app-2 first visit with an existing IdP session skips login
and consent` records that gap and fails on `main`. The fix is
[PR #26](https://github.com/chrisregis100/authbase/pull/26), which is not on `main` until it is
merged. Do not treat the first visit as fixed before that merge.

## Other test commands

```sh
pnpm lint
pnpm typecheck
pnpm test              # unit tests, then pnpm test:caddy
pnpm test:caddy        # needs a `caddy` binary on PATH
pnpm test:integration  # @authbase/db against DATABASE_URL
pnpm format:check
pnpm build
```

`pnpm test` runs wall-clock budgets in `@authbase/config` (`presets.test.ts`, 5000 ms) and
`@authbase/contracts` (`audit.test.ts`, 2000 ms). Those assertions can fail under load. They are
pre-existing; this documentation does not change them.
