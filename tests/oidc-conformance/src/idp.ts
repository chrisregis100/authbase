import { Redis } from 'ioredis';

import type { ConformanceConfig } from './config.js';
import { CookieJar, fetchManual } from './http.js';
import { extractUrl, waitForMailpitMessage } from './mailpit.js';

const CSRF_HEADER = 'X-CSRF-Token';

export interface CsrfSession {
  readonly jar: CookieJar;
  readonly token: string;
}

export async function waitForIdp(origin: string): Promise<void> {
  const deadline = Date.now() + 30_000;
  while (Date.now() < deadline) {
    try {
      const response = await fetch(`${origin}/healthz`);
      if (response.ok) {
        return;
      }
    } catch {
      // IdP is still starting.
    }
    await delay(250);
  }
  throw new Error(`IdP at ${origin} did not become healthy`);
}

export async function resetRateLimits(config: ConformanceConfig): Promise<void> {
  const redis = new Redis(config.redisUrl);
  try {
    const keys = await redis.keys(`${config.redisKeyPrefix}:rl:*`);
    if (keys.length > 0) {
      await redis.del(...keys);
    }
  } finally {
    redis.disconnect();
  }
}

export async function issueCsrf(
  config: ConformanceConfig,
  jar: CookieJar = new CookieJar(),
): Promise<CsrfSession> {
  const response = await fetchManual(`${config.idpOrigin}/api/v1/auth/csrf`, {
    jar,
    headers: originHeaders(config),
  });
  if (!response.ok) {
    throw new Error(`CSRF issue failed: ${String(response.status)}`);
  }
  const body = (await response.json()) as { csrfToken: string };
  return { jar, token: body.csrfToken };
}

export async function registerAndVerify(input: {
  readonly config: ConformanceConfig;
  readonly email: string;
  readonly password: string;
  readonly name: string;
}): Promise<void> {
  const csrf = await issueCsrf(input.config);
  const registered = await fetchManual(`${input.config.idpOrigin}/api/v1/auth/register`, {
    method: 'POST',
    jar: csrf.jar,
    headers: mutationHeaders(input.config, csrf.token),
    body: JSON.stringify({
      email: input.email,
      password: input.password,
      name: input.name,
    }),
  });
  if (registered.status !== 202) {
    throw new Error(`register failed: ${String(registered.status)} ${await registered.text()}`);
  }
  const message = await waitForMailpitMessage({
    mailpitOrigin: input.config.mailpitOrigin,
    to: input.email,
  });
  const verifyUrl = extractUrl(`${message.Text}\n${message.HTML}`);
  const token = new URL(verifyUrl).searchParams.get('token');
  if (token === null) {
    throw new Error('verification email did not contain a token');
  }
  const verified = await fetchManual(`${input.config.idpOrigin}/api/v1/auth/verify-email`, {
    method: 'POST',
    jar: csrf.jar,
    headers: mutationHeaders(input.config, csrf.token),
    body: JSON.stringify({ token }),
  });
  if (!verified.ok) {
    throw new Error(`verify-email failed: ${String(verified.status)}`);
  }
}

export async function login(input: {
  readonly config: ConformanceConfig;
  readonly email: string;
  readonly password: string;
  readonly extraHeaders?: Record<string, string>;
}): Promise<{ response: Response; jar: CookieJar; body: unknown }> {
  const csrf = await issueCsrf(input.config);
  const response = await fetchManual(`${input.config.idpOrigin}/api/v1/auth/login`, {
    method: 'POST',
    jar: csrf.jar,
    headers: {
      ...mutationHeaders(input.config, csrf.token),
      ...input.extraHeaders,
    },
    body: JSON.stringify({ email: input.email, password: input.password }),
  });
  const body: unknown = await response.json();
  return { response, jar: csrf.jar, body };
}

export function originHeaders(config: ConformanceConfig): Record<string, string> {
  return {
    origin: config.publicOrigin,
    referer: `${config.publicOrigin}/`,
  };
}

export function mutationHeaders(
  config: ConformanceConfig,
  csrfToken: string,
): Record<string, string> {
  return {
    ...originHeaders(config),
    'content-type': 'application/json',
    [CSRF_HEADER]: csrfToken,
  };
}

function delay(ms: number): Promise<void> {
  return new Promise((resolve) => {
    setTimeout(resolve, ms);
  });
}
