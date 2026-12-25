# AuthBase SSO

Centralized OAuth 2.0 / OpenID Connect identity provider. One login on AuthBase, then relying
parties use Authorization Code + PKCE `S256`. Local development serves `apps/idp-api` and
`apps/web` from a single Caddy origin so the IdP can set `__Host-` cookies.

Phase 1 on this tree: IdP API, auth portal, account and admin consoles, `@authbase/sdk`, dual
demo apps, OIDC conformance and Playwright E2E.

## Requirements

- Node.js 22 (see [`.nvmrc`](.nvmrc))
- pnpm 10.33.4 (`packageManager` in [`package.json`](package.json))
- Docker Compose for the local stack (PostgreSQL 16, Redis 7, Mailpit, Caddy)

PostgreSQL, Redis and Mailpit can also run natively on the same ports (`5432`, `6379`, `1025` /
`8025`). Caddy HTTPS and `pnpm dev:infra:peer` need the Compose stack.

## Install

```sh
pnpm install
pnpm build
```

`apps/idp-api` imports workspace packages from `dist/`. Build before migrate, seed, or starting
the API.

## Environment

Copy the root template and keep the throwaway values for local work only:

```sh
cp .env.example .env
```

`TRUST_PROXY=true` requires a non-empty `TRUSTED_PROXY_PEERS` (`SEC-16`). Leave the list empty
until Caddy is up, then fill it with the address printed by `pnpm dev:infra:peer`. Details:
[`docs/guides/local-caddy.md`](docs/guides/local-caddy.md).

`apps/idp-api` and `apps/web` read `process.env` only. They do not load `.env` themselves. Pass
the file with `tsx --env-file`. Put `--` after `pnpm exec` so pnpm does not swallow `--env-file`.
Do not `source` `.env` in the shell: `EMAIL_FROM` contains spaces and `<>`.

Per-app templates, if you prefer a file next to the process:

- [`apps/idp-api/.env.example`](apps/idp-api/.env.example)
- [`apps/web/.env.example`](apps/web/.env.example)
- [`apps/demo-app/.env.demo-app-1.example`](apps/demo-app/.env.demo-app-1.example)
- [`apps/demo-app/.env.demo-app-2.example`](apps/demo-app/.env.demo-app-2.example)

`apps/demo-app` loads `.env.demo-app-1` or `.env.demo-app-2` from its package directory.

## Local stack

```sh
pnpm dev:infra
pnpm db:migrate
pnpm db:seed
```

| Service    | Address                                                |
| :--------- | :----------------------------------------------------- |
| PostgreSQL | `localhost:5432`                                       |
| Redis      | `localhost:6379`                                       |
| Mailpit    | SMTP `localhost:1025`, UI `http://localhost:8025`      |
| Caddy      | `https://auth.authbase.local`, `http://localhost:8080` |

Seed accounts: `admin@authbase.local` / `authbase-admin-dev-password` and
`user@authbase.local` / `authbase-user-dev-password`. Demo clients: `demo-app-1` (third-party,
consent) and `demo-app-2` (first-party).

Stop with `pnpm dev:infra:down`. Wipe volumes with `pnpm dev:infra:reset`.

### Discover the Caddy peer, then start the apps

Nothing else may be bound to `:4000` during discovery:

```sh
pnpm dev:infra:peer
# in another terminal:
curl -sS http://127.0.0.1:8080/healthz
```

Set `TRUSTED_PROXY_PEERS` in `.env` to the printed address. Then, in separate terminals:

```sh
# apps/idp-api — :4000
pnpm --filter @authbase/idp-api exec -- tsx watch --env-file=../../.env src/index.ts

# apps/web — :3000 (override PORT from the shared template)
PORT=3000 pnpm --filter @authbase/web exec -- tsx --env-file=../../.env src/server/index.ts
```

Behind Caddy, leave `IDP_API_INTERNAL_URL` unset. Caddy already routes `/api/v1/*` and `/oauth/*`
to the IdP.

HTTPS hostname, CA trust, and the HTTP fallback: [`docs/guides/local-caddy.md`](docs/guides/local-caddy.md).

### Demo apps

```sh
cp apps/demo-app/.env.demo-app-1.example apps/demo-app/.env.demo-app-1
cp apps/demo-app/.env.demo-app-2.example apps/demo-app/.env.demo-app-2
```

If you use the HTTP fallback origin, set `AUTHBASE_ISSUER` in both files to
`http://localhost:8080`. For HTTPS, export Caddy's CA:

```sh
export NODE_EXTRA_CA_CERTS=/absolute/path/to/authbase-local-ca.crt
```

```sh
pnpm --filter @authbase/demo-app dev:demo-app-1   # http://localhost:3001
pnpm --filter @authbase/demo-app dev:demo-app-2   # http://localhost:3002
```

Open `https://auth.authbase.local/login` (or `http://localhost:8080/login`) after trusting the
local CA. Direct ports `:4000` and `:3000` skip Caddy; use them only when you also set the
matching HTTP issuer and, for the portal, `IDP_API_INTERNAL_URL=http://127.0.0.1:4000`.

## First-party silent SSO on current `main`

After login and consent on `demo-app-1`, the first visit to first-party `demo-app-2` with an
existing IdP session still opens `/consent` on current `main`. After a grant exists,
`prompt=none` is silent. The first-visit fix is
[PR #26](https://github.com/chrisregis100/authbase/pull/26) and is not documented here as landed
until that PR is merged.

## Tests

```sh
pnpm lint
pnpm typecheck
pnpm test
pnpm test:integration
pnpm format:check
pnpm build
```

Phase 1 gates (live IdP, Mailpit, and for E2E the portal plus both demo apps):

```sh
# after pnpm db:migrate && pnpm db:seed
node tests/e2e/scripts/start-stack.mjs          # IdP only, conformance
AUTHBASE_CONFORMANCE=1 pnpm test:conformance

node tests/e2e/scripts/start-stack.mjs --e2e    # IdP + web + demo apps
pnpm --filter @authbase/e2e exec playwright install --with-deps chromium
pnpm test:e2e
```

`pnpm test:conformance` skips the suite unless `AUTHBASE_CONFORMANCE=1`. Full wait loops and
environment variables: [`docs/guides/phase-1-tests.md`](docs/guides/phase-1-tests.md).

`pnpm test` includes wall-clock budgets in `@authbase/config` and `@authbase/contracts`. Those
checks can fail under load; the budgets are unchanged.

## Workspace

| Path                        | Role                                     |
| :-------------------------- | :--------------------------------------- |
| `apps/idp-api`              | Hono IdP, OIDC, auth and admin APIs      |
| `apps/web`                  | Login, consent, account, admin portal    |
| `apps/demo-app`             | Dual relying party (`:3001` and `:3002`) |
| `packages/sdk`              | Relying-party SDK                        |
| `packages/db`               | Schema, migrations, development seed     |
| `infra/docker`              | Compose stack and Caddyfile              |
| `tests/oidc-conformance`    | Phase 1 OIDC and security gates          |
| `tests/e2e`                 | Playwright dual-app SSO                  |
| `docs/adr`, `docs/security` | Architecture decisions and threat model  |

## Database

```sh
pnpm db:migrate
pnpm db:seed
pnpm db:reset      # refused in production
pnpm db:generate   # after a schema change in packages/db
```

More detail: [`packages/db/README.md`](packages/db/README.md),
[`infra/docker/README.md`](infra/docker/README.md).
