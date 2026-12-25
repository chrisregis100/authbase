# Local development stack

PostgreSQL 16, Redis 7, Mailpit and a Caddy single-origin reverse proxy. Local development and CI
only: every credential here is a throwaway development value.

```sh
pnpm dev:infra        # start everything and wait until all healthchecks pass
pnpm dev:infra:logs   # follow logs
pnpm dev:infra:down   # stop, keep data
pnpm dev:infra:reset  # stop and delete volumes (database, Caddy CA)
pnpm dev:infra:peer   # print the TCP peer apps/idp-api must trust, then exit (SEC-16)
pnpm test:caddy       # Caddyfile, Compose and SEC-16 proxy invariants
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
cookies. Caddy is the only local entry point (`DEC-02`, `SEC-16`).

| Path                                                             | Upstream                                      |
| :--------------------------------------------------------------- | :-------------------------------------------- |
| `/.well-known/*`, `/oauth/*`, `/api/v1/*`, `/healthz`, `/readyz` | `apps/idp-api` on `host.docker.internal:4000` |
| everything else                                                  | `apps/web` on `host.docker.internal:3000`     |

Request and response headers pass through unchanged (`Host`, `Cookie`, `Set-Cookie`, `Location`,
`Authorization`, `Origin`, `Referer`, `X-CSRF-Token`, `X-Request-Id`). Caddy overwrites
`X-Forwarded-For`, `X-Forwarded-Proto` and `X-Forwarded-Host` with the values of the real
connection and caches nothing. It trusts no incoming proxy, so a client-supplied `X-Forwarded-*`
header is discarded. Until the apps are running, Caddy answers `502`.

The apps must listen on `0.0.0.0` (not only `127.0.0.1`) to be reachable from the Caddy container
on Linux. To point Caddy at other upstreams, set `IDP_API_UPSTREAM` and `WEB_UPSTREAM`
(`host:port`) before starting the stack.

## `TRUSTED_PROXY_PEERS` (`SEC-16`)

`apps/idp-api` (and later `apps/web`) honor `X-Forwarded-*` only when the direct TCP peer belongs
to `TRUSTED_PROXY_PEERS`. `TRUST_PROXY=true` without that list must fail closed. Local values for
the host processes live in [`idp-api.env.example`](./idp-api.env.example).

The address to trust is the TCP peer that the **host** process observes when Caddy connects to
`:4000`. That value is platform-dependent:

| Runtime             | Peer observed by `apps/idp-api` on the host                             |
| :------------------ | :---------------------------------------------------------------------- |
| Linux Docker Engine | Usually the Caddy container IP on the Compose network                   |
| Docker Desktop      | A host-side Desktop address, not the container IP inside the Desktop VM |

Do not copy a Compose subnet, the Compose gateway, or `127.0.0.1` into the list. The gateway is
owned by the host, and loopback is how a local client reaches the app directly.

Discover the peer after the stack is up and nothing else is bound to `:4000`:

```sh
pnpm dev:infra
pnpm dev:infra:peer
# in another terminal:
curl -sS http://127.0.0.1:8080/healthz
```

`pnpm dev:infra:peer` prints the observed address, then exits so `apps/idp-api` can bind `:4000`. Set:

```sh
TRUST_PROXY=true
TRUSTED_PROXY_PEERS=<printed-address>
```

Re-run the discovery after recreating the Compose network. Production peers are the TCP addresses
of the deployed reverse proxy, never a Docker development value.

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
