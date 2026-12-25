import { createAuthBaseClient } from '@authbase/sdk';
import { createAuthBaseNextHandlers } from '@authbase/sdk/next';

import { loadEnv } from '@/config/env';
import { markSessionLoggedOut } from '@/lib/refresh-session';

const DEMO_SCOPES = ['openid', 'profile', 'email', 'offline_access'] as const;

function createHandlers(prompt?: 'none') {
  const env = loadEnv();
  const client = createAuthBaseClient({
    issuer: env.issuer,
    clientId: env.clientId,
    clientSecret: env.clientSecret,
    redirectUri: env.redirectUri,
    postLogoutRedirectUri: env.postLogoutRedirectUri,
    scopes: [...DEMO_SCOPES],
    allowInsecureLoopback: env.nodeEnv !== 'production',
  });
  const handlers = createAuthBaseNextHandlers(client, {
    sessionSecret: env.sessionSecret,
    cookiePrefix: env.cookiePrefix,
    defaultReturnTo: '/dashboard',
    authorizationParams: {
      scopes: [...DEMO_SCOPES],
      ...(prompt === undefined ? {} : { prompt }),
    },
    onBackchannelLogout: (event) => {
      if (event.sid !== undefined) {
        markSessionLoggedOut(event.sid);
      }
    },
  });
  return { client, env, handlers };
}

let cached: ReturnType<typeof createHandlers> | undefined;
let silentCached: ReturnType<typeof createHandlers> | undefined;

export function getAuthRuntime() {
  cached ??= createHandlers();
  return cached;
}

export function getSilentAuthRuntime() {
  silentCached ??= createHandlers('none');
  return silentCached;
}

export function resetAuthRuntimeForTests(): void {
  cached = undefined;
  silentCached = undefined;
}
