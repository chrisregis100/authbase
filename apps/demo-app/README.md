# `@authbase/demo-app`

Next.js App Router relying party for AuthBase. The same codebase runs twice:

| Instance     | URL                   | Client                                      | Role                        |
| ------------ | --------------------- | ------------------------------------------- | --------------------------- |
| `demo-app-1` | http://localhost:3001 | `demo-app-1` confidential, consent required | Login + consent + dashboard |
| `demo-app-2` | http://localhost:3002 | `demo-app-2` confidential, first-party      | Silent SSO                  |

The app consumes only `@authbase/sdk` and `@authbase/sdk/next`. PKCE, token exchange, JWT
verification, login, callback, logout and session cookies stay in the SDK. Tokens are stored in
encrypted HttpOnly cookies, never in `localStorage`.

Redirect URIs follow `SEC-08`: `https://` in production; `http://localhost` and `http://127.0.0.1`
outside production. Development seeds register both loopback hosts.

## Local run

```sh
cp apps/demo-app/.env.demo-app-1.example apps/demo-app/.env.demo-app-1
cp apps/demo-app/.env.demo-app-2.example apps/demo-app/.env.demo-app-2
pnpm --filter @authbase/demo-app dev:demo-app-1
pnpm --filter @authbase/demo-app dev:demo-app-2
```

`pnpm --filter @authbase/demo-app dev` loads `.env.demo-app-1` when that file exists. Use
`dev:demo-app-2` for the second instance.

The process binds `0.0.0.0:$PORT` and validates the environment with Zod before listening.
