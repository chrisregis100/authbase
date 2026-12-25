# Local development stack

PostgreSQL 16, Redis 7, Mailpit and a Caddy single-origin reverse proxy. Local development and CI
only: every credential here is a throwaway development value.

```sh
pnpm dev:infra        # start everything and wait until all healthchecks pass
pnpm dev:infra:logs   # follow logs
pnpm dev:infra:down   # stop, keep data
pnpm dev:infra:reset  # stop and delete volumes (database, Caddy CA)
```

| Service    | Address on the host                                             | Development values                                                  |
| :--------- | :-------------------------------------------------------------- | :------------------------------------------------------------------ |
| PostgreSQL | `localhost:5432`                                                | `postgres://authbase:authbase_dev_password@localhost:5432/authbase` |
| Redis      | `localhost:6379`                                                | `redis://localhost:6379` (no persistence)                           |
| Mailpit    | SMTP `localhost:1025`, UI and API `http://localhost:8025`       | accepts any SMTP credentials                                        |
| Caddy      | `https://auth.authbase.local`, fallback `http://localhost:8080` | proxies to the apps running on the host (`:4000` and `:3000`)       |

All ports are published on `127.0.0.1` only.

## Database schema

The schema lives in `packages/db`. These commands target `DATABASE_URL`, or the PostgreSQL service
above when it is not set:

```sh
pnpm db:migrate        # apply the pending migrations
pnpm db:seed           # insert development accounts, keys and demo clients (refused in production)
pnpm db:reset          # drop everything, then apply all migrations (refused in production)
pnpm db:generate       # write a new migration after a change in packages/db/src/schema
pnpm test:integration  # integration tests, in a throwaway database on the same server
```

## Single origin

Caddy serves `apps/idp-api` and `apps/web` from one origin so the IdP can set strict `__Host-`
cookies.

| Path                                                             | Upstream                                      |
| :--------------------------------------------------------------- | :-------------------------------------------- |
| `/.well-known/*`, `/oauth/*`, `/api/v1/*`, `/healthz`, `/readyz` | `apps/idp-api` on `host.docker.internal:4000` |
| everything else                                                  | `apps/web` on `host.docker.internal:3000`     |

Request and response headers pass through unchanged. Caddy overwrites `X-Forwarded-For`,
`X-Forwarded-Proto` and `X-Forwarded-Host` with the values of the real connection and caches
nothing. Until the apps are running, Caddy answers `502`.

The apps must listen on `0.0.0.0` (not only `127.0.0.1`) to be reachable from the Caddy container
on Linux. Requests coming from the host reach the apps with the Docker gateway address in
`X-Forwarded-For`. To point Caddy at other upstreams, set `IDP_API_UPSTREAM` and `WEB_UPSTREAM`
(`host:port`) before starting the stack.

## HTTPS origin `https://auth.authbase.local`

1. Map the hostname to the loopback address:

   ```sh
   echo '127.0.0.1 auth.authbase.local' | sudo tee -a /etc/hosts
   ```

2. Trust Caddy's internal CA. Export its root certificate, then add it to your OS or browser trust
   store:

   ```sh
   docker compose -f infra/docker/docker-compose.yml exec caddy \
     cat /data/caddy/pki/authorities/local/root.crt > authbase-local-ca.crt
   ```

   Node.js processes that call the HTTPS origin (for example `apps/demo-app`) need
   `NODE_EXTRA_CA_CERTS=/absolute/path/to/authbase-local-ca.crt`. Do not commit the exported
   certificate. The CA lives in the `caddy-data` volume and is regenerated after
   `pnpm dev:infra:reset`.

## HTTP fallback `http://localhost:8080`

Same routing without TLS, for headless CI that does not trust the internal CA. In this mode
`X-Forwarded-Proto` is `http`, so the IdP issuer and public origin must be `http://localhost:8080`.
