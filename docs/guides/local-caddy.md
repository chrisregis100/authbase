# Local Caddy single origin

Caddy is the only local entry point (`DEC-02`, `SEC-16`). It serves `apps/idp-api` and `apps/web`
from one origin so the IdP can set strict `__Host-` cookies.

The Compose stack, healthchecks and service table live in
[`infra/docker/README.md`](../../infra/docker/README.md). This guide is the host-side procedure
that matches current `main`.

## Start the proxy

```sh
pnpm dev:infra        # Postgres 16, Redis 7, Mailpit, Caddy; wait for healthchecks
pnpm dev:infra:logs
pnpm dev:infra:down   # stop, keep data
pnpm dev:infra:reset  # stop and delete volumes (database and Caddy CA)
pnpm test:caddy       # Caddyfile, Compose and SEC-16 invariants (needs a `caddy` binary)
```

| Origin                        | Use                                                    |
| :---------------------------- | :----------------------------------------------------- |
| `https://auth.authbase.local` | Canonical local origin (Caddy internal CA)             |
| `http://localhost:8080`       | Same routing without TLS, for clients that skip the CA |

Until the apps listen on the host, Caddy answers `502`. Both apps must bind `0.0.0.0`, not only
`127.0.0.1`, so the Caddy container can reach them.

| Path                                                             | Upstream                                      |
| :--------------------------------------------------------------- | :-------------------------------------------- |
| `/.well-known/*`, `/oauth/*`, `/api/v1/*`, `/healthz`, `/readyz` | `apps/idp-api` on `host.docker.internal:4000` |
| everything else                                                  | `apps/web` on `host.docker.internal:3000`     |

Caddy overwrites `X-Forwarded-For`, `X-Forwarded-Proto` and `X-Forwarded-Host` from the real
connection and trusts no incoming proxy. A client-supplied `X-Forwarded-*` header is discarded.

## `TRUSTED_PROXY_PEERS` (`SEC-16`, A30)

`apps/idp-api` and `apps/web` honor `X-Forwarded-*` only when `TRUST_PROXY=true` **and** the
direct TCP peer belongs to `TRUSTED_PROXY_PEERS`. `TRUST_PROXY=true` with an empty list fails
closed: the process refuses to start.

The address to trust is the TCP peer that the **host** process observes when Caddy connects to
`:4000`. That value is platform-dependent:

| Runtime             | Peer observed by the host process                                       |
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

`pnpm dev:infra:peer` prints the observed address, then exits so `apps/idp-api` can bind `:4000`.
Put that address in `.env`:

```sh
TRUST_PROXY=true
TRUSTED_PROXY_PEERS=<printed-address>
```

Use the same peer for `apps/web`. Re-run the discovery after recreating the Compose network.
Production peers are the TCP addresses of the deployed reverse proxy, never a Docker development
value.

The root template is [`.env.example`](../../.env.example). Per-app templates:
[`apps/idp-api/.env.example`](../../apps/idp-api/.env.example),
[`apps/web/.env.example`](../../apps/web/.env.example),
[`infra/docker/idp-api.env.example`](../../infra/docker/idp-api.env.example).

## HTTPS origin `https://auth.authbase.local`

1. Map the hostname to loopback:

   ```sh
   echo '127.0.0.1 auth.authbase.local' | sudo tee -a /etc/hosts
   ```

2. Trust Caddy's internal CA. Export the root certificate, then add it to the OS or browser trust
   store:

   ```sh
   docker compose -f infra/docker/docker-compose.yml exec caddy \
     cat /data/caddy/pki/authorities/local/root.crt > authbase-local-ca.crt
   ```

   Node.js processes that call the HTTPS origin (for example `apps/demo-app`) need
   `NODE_EXTRA_CA_CERTS` set to the absolute path of that file. Do not commit the exported
   certificate. The CA lives in the `caddy-data` volume and is regenerated after
   `pnpm dev:infra:reset`.

Keep the IdP issuer and public origin on `https://auth.authbase.local`, with
`AUTHBASE_COOKIE_SECURE=true`.

## HTTP fallback `http://localhost:8080`

Same routing without TLS. In this mode `X-Forwarded-Proto` is `http`, so set:

```sh
AUTHBASE_ISSUER=http://localhost:8080
AUTHBASE_PUBLIC_ORIGIN=http://localhost:8080
AUTHBASE_COOKIE_SECURE=false
```

Point `apps/demo-app` `AUTHBASE_ISSUER` at the same origin. Demo redirect URIs stay on
`http://localhost:3001` and `http://localhost:3002` (`SEC-08` loopback allowance outside
production).
