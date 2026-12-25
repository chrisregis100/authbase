# @authbase/web

Authentication portal for AuthBase (`/login`, `/register`, `/forgot-password`, `/reset-password`,
`/verify-email`, `/error`, interrupted OIDC login). Next.js App Router, React Server Components by
default, `@authbase/ui` primitives.

The process listens on `0.0.0.0:$PORT` (default `3000`). Copy `.env.example`. `TRUST_PROXY=true`
requires a non-empty `TRUSTED_PROXY_PEERS` (`SEC-16`).

Behind Caddy, keep `IDP_API_INTERNAL_URL` unused: the reverse proxy already sends `/api/v1/*` and
`/oauth/*` to `apps/idp-api`. Set `IDP_API_INTERNAL_URL` only when the browser talks to this app
directly; the Node server then proxies those paths and forwards the `SEC-16` client IP.

No token, session, or secret is stored in `localStorage` or `sessionStorage`.
