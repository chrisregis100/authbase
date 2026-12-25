# @authbase/sdk

Relying-party SDK for AuthBase SSO. Runtime dependencies are `jose` and `zod` only. The root
entrypoint is framework-agnostic; Next.js App Router helpers live on `@authbase/sdk/next`.

## Root client

```ts
import { createAuthBaseClient } from '@authbase/sdk';

const client = createAuthBaseClient({
  issuer: 'https://auth.authbase.dev',
  clientId: process.env.AUTHBASE_CLIENT_ID!,
  clientSecret: process.env.AUTHBASE_CLIENT_SECRET,
  redirectUri: 'http://localhost:3001/api/auth/callback',
  postLogoutRedirectUri: 'http://localhost:3001',
});
```

The client implements Authorization Code + PKCE `S256`, discovery, token exchange, refresh,
revocation, userinfo, RP-initiated logout, ID token verification and `verifyAccessToken`.

## Next.js

```ts
import { createAuthBaseClient } from '@authbase/sdk';
import { createAuthBaseNextHandlers } from '@authbase/sdk/next';

const client = createAuthBaseClient({/* ... */});
export const { login, callback, logout } = createAuthBaseNextHandlers(client, {
  sessionSecret: process.env.AUTHBASE_SESSION_SECRET!,
});
```

OAuth transaction data and the local RP session are stored in `HttpOnly` cookies. Tokens are never
written to `localStorage`.
