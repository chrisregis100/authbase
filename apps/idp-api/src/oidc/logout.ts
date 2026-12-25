import { findRedirectUriViolation, isRegisteredRedirectUri } from '@authbase/contracts';
import { generateOpaqueToken } from '@authbase/crypto';
import { oauthClients, refreshTokens, sessions, type Database } from '@authbase/db';
import type { HttpBindings } from '@hono/node-server';
import { and, eq, isNull } from 'drizzle-orm';
import type { Context } from 'hono';
import type { Redis } from 'ioredis';

import type { AppEnv } from '../context.js';
import {
  CSRF_TTL_SEC,
  clearSessionCookie,
  readCsrfCookie,
  readSessionToken,
  setCsrfCookie,
} from '../http/cookies.js';
import { writeAuditLog } from '../services/audit.js';
import {
  csrfTokensMatch,
  issueCsrfToken,
  originAllowed,
  parseCsrfToken,
  readCsrfToken,
  storeCsrfToken,
} from '../services/csrf.js';
import { loadSessionByToken, revokeSession } from '../services/session.js';
import { oidcCookieNames } from './cookies.js';
import { allowInsecureLoopback } from './guards.js';
import { loadPublishedSigningKeys } from './jwks.js';
import { verifyIdTokenHint } from './jwt-verify.js';
import { readIncomingBody } from './request-body.js';

const LOGOUT_TTL_SEC = 600;

interface LogoutRequest {
  readonly idTokenHint: string | undefined;
  readonly clientId: string | undefined;
  readonly postLogoutRedirectUri: string | undefined;
  readonly state: string | undefined;
}

interface PendingLogout extends LogoutRequest {
  readonly sid: string | undefined;
  readonly subject: string | undefined;
}

export async function handleLogout(c: Context<AppEnv>): Promise<Response> {
  const request = await readLogoutRequest(c);
  if (request === undefined) {
    return oauthError(c, 400, 'invalid_request');
  }

  if (request.postLogoutRedirectUri !== undefined && request.idTokenHint === undefined) {
    return oauthError(c, 400, 'invalid_request');
  }

  let hintClientId: string | undefined;
  let hintSid: string | undefined;
  let hintSubject: string | undefined;
  if (request.idTokenHint !== undefined) {
    const keys = await loadPublishedSigningKeys({
      db: c.get('db'),
      masterKeys: c.get('env').masterKeys,
      activeEncryptionKeyVersion: c.get('env').activeEncryptionKeyVersion,
      logger: c.get('logger'),
    });
    const verified = verifyIdTokenHint({
      token: request.idTokenHint,
      keys,
      issuer: c.get('env').issuer,
    });
    if (!verified.ok) {
      return oauthError(c, 400, 'invalid_request');
    }
    hintClientId = verified.value.clientId;
    hintSid = verified.value.sid;
    hintSubject = verified.value.subject;
    if (request.clientId !== undefined && request.clientId !== hintClientId) {
      return oauthError(c, 400, 'invalid_request');
    }
  }

  const clientId = hintClientId ?? request.clientId;
  if (request.postLogoutRedirectUri !== undefined) {
    if (clientId === undefined) {
      return oauthError(c, 400, 'invalid_request');
    }
    const allowed = await postLogoutUriAllowed(c, clientId, request.postLogoutRedirectUri);
    if (!allowed) {
      return oauthError(c, 400, 'invalid_request');
    }
  }

  if (request.idTokenHint !== undefined && request.postLogoutRedirectUri !== undefined) {
    await destroyCurrentSession(c, { hintedSid: hintSid, hintedSubject: hintSubject });
    return redirectAfterLogout(c, request.postLogoutRedirectUri, request.state);
  }

  const pendingId = generateOpaqueToken();
  const pending: PendingLogout = {
    ...request,
    sid: hintSid ?? (await currentSessionId(c)),
    subject: hintSubject,
  };
  await c
    .get('redis')
    .set(`oidc:logout:${pendingId}`, JSON.stringify(pending), 'EX', LOGOUT_TTL_SEC);
  const confirm = new URL('/logout/confirm', trimSlash(c.get('env').publicOrigin) + '/');
  confirm.searchParams.set('logout', pendingId);
  return c.redirect(confirm.toString(), 303);
}

export async function handleLogoutConfirmGet(c: Context<AppEnv>): Promise<Response> {
  const pendingId = c.req.query('logout');
  if (pendingId === undefined || pendingId.length === 0) {
    return oauthError(c, 400, 'invalid_request');
  }
  const pending = await readPendingLogout(c.get('redis'), pendingId);
  if (pending === undefined) {
    return oauthError(c, 400, 'invalid_request');
  }
  const csrf = await issueLogoutCsrf(c);
  const action = '/logout/confirm';
  const html = `<!DOCTYPE html>
<html lang="fr">
<head>
  <meta charset="utf-8">
  <title>Confirmer la déconnexion</title>
</head>
<body>
  <h1>Confirmer la déconnexion</h1>
  <p>Une application demande la fermeture de votre session AuthBase.</p>
  <form method="post" action="${action}">
    <input type="hidden" name="logout" value="${escapeHtml(pendingId)}">
    <input type="hidden" name="csrf" value="${escapeHtml(csrf)}">
    <button type="submit" name="confirm" value="yes">Se déconnecter</button>
  </form>
</body>
</html>`;
  c.header('Cache-Control', 'no-store');
  c.header('Content-Type', 'text/html; charset=utf-8');
  return c.body(html, 200);
}

export async function handleLogoutConfirmPost(c: Context<AppEnv>): Promise<Response> {
  if (!originAllowed(c.get('env').publicOrigin, c.req.header('origin'), c.req.header('referer'))) {
    return oauthError(c, 400, 'invalid_request');
  }
  const body = await readFormBody(c);
  const pendingId = body.get('logout') ?? '';
  const csrf = body.get('csrf') ?? '';
  const cookieToken = readCsrfCookie(c);
  if (
    pendingId.length === 0 ||
    csrf.length === 0 ||
    cookieToken === undefined ||
    !csrfTokensMatch(cookieToken, csrf)
  ) {
    return oauthError(c, 400, 'invalid_request');
  }
  const parsed = parseCsrfToken(csrf, c.get('env').cookieSigningSecrets);
  if (parsed === undefined) {
    return oauthError(c, 400, 'invalid_request');
  }
  const record = await readCsrfToken(c.get('redis'), parsed.tokenId);
  if (record === undefined) {
    return oauthError(c, 400, 'invalid_request');
  }
  const pending = await readPendingLogout(c.get('redis'), pendingId);
  if (pending === undefined) {
    return oauthError(c, 400, 'invalid_request');
  }
  await c.get('redis').del(`oidc:logout:${pendingId}`);
  await destroyCurrentSession(c, { hintedSid: pending.sid, hintedSubject: pending.subject });
  if (pending.postLogoutRedirectUri !== undefined) {
    return redirectAfterLogout(c, pending.postLogoutRedirectUri, pending.state);
  }
  return c.redirect(new URL('/', trimSlash(c.get('env').publicOrigin) + '/').toString(), 303);
}

async function destroyCurrentSession(
  c: Context<AppEnv>,
  hint: { readonly hintedSid: string | undefined; readonly hintedSubject: string | undefined },
): Promise<void> {
  const token = readSessionToken(c);
  const loaded =
    token === undefined
      ? undefined
      : await loadSessionByToken({ db: c.get('db'), redis: c.get('redis'), token });
  const cookieSession = loaded?.session;
  const session = await resolveLogoutSession(c, {
    cookieSession,
    hintedSid: hint.hintedSid,
    hintedSubject: hint.hintedSubject,
  });
  if (session !== undefined) {
    await revokeSession({
      db: c.get('db'),
      redis: c.get('redis'),
      session,
      refreshRevokedReason: 'logout',
    });
    await c
      .get('db')
      .update(refreshTokens)
      .set({ revokedAt: new Date(), revokedReason: 'logout' })
      .where(and(eq(refreshTokens.sessionId, session.id), isNull(refreshTokens.revokedAt)));
    await writeAuditLog(
      c.get('db'),
      {
        ipAddress: c.get('clientIp'),
        userAgent: c.req.header('user-agent'),
        requestId: c.get('requestId'),
      },
      {
        eventType: 'auth.logout',
        outcome: 'success',
        metadata: { initiatedBy: 'rp_logout' },
        actorUserId: session.userId,
        targetUserId: session.userId,
        sessionId: session.id,
      },
      c.get('logger'),
    );
  }
  if (session !== undefined && cookieSession?.id === session.id) {
    clearSessionCookie(c);
    const sessionCookie = oidcCookieNames(c.get('env').cookieSecure).session;
    c.header(
      'Set-Cookie',
      `${sessionCookie}=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax${
        c.get('env').cookieSecure ? '; Secure' : ''
      }`,
      { append: true },
    );
  }
}

async function resolveLogoutSession(
  c: Context<AppEnv>,
  input: {
    readonly cookieSession: typeof sessions.$inferSelect | undefined;
    readonly hintedSid: string | undefined;
    readonly hintedSubject: string | undefined;
  },
): Promise<typeof sessions.$inferSelect | undefined> {
  if (input.hintedSid !== undefined) {
    if (input.cookieSession !== undefined && input.cookieSession.id === input.hintedSid) {
      if (input.hintedSubject !== undefined && input.cookieSession.userId !== input.hintedSubject) {
        return undefined;
      }
      return input.cookieSession;
    }
    const hinted = await loadSessionById(c.get('db'), input.hintedSid);
    if (hinted === undefined) {
      return undefined;
    }
    if (input.hintedSubject !== undefined && hinted.userId !== input.hintedSubject) {
      return undefined;
    }
    return hinted;
  }
  if (
    input.cookieSession !== undefined &&
    input.hintedSubject !== undefined &&
    input.cookieSession.userId !== input.hintedSubject
  ) {
    return undefined;
  }
  return input.cookieSession;
}

async function issueLogoutCsrf(c: Context<AppEnv>): Promise<string> {
  const issued = issueCsrfToken({ secrets: c.get('env').cookieSigningSecrets });
  await storeCsrfToken(c.get('redis'), issued.tokenId, issued.record, CSRF_TTL_SEC);
  setCsrfCookie(c, issued.token);
  return issued.token;
}

async function postLogoutUriAllowed(
  c: Context<AppEnv>,
  clientId: string,
  uri: string,
): Promise<boolean> {
  const violation = findRedirectUriViolation(uri, {
    allowInsecureLoopback: allowInsecureLoopback(c.get('env')),
  });
  if (violation !== null) {
    return false;
  }
  const rows = await c
    .get('db')
    .select({
      status: oauthClients.status,
      postLogoutRedirectUris: oauthClients.postLogoutRedirectUris,
    })
    .from(oauthClients)
    .where(eq(oauthClients.clientId, clientId))
    .limit(1);
  const client = rows[0];
  if (client === undefined || client.status !== 'active') {
    return false;
  }
  return isRegisteredRedirectUri(client.postLogoutRedirectUris, uri);
}

async function readLogoutRequest(c: Context<AppEnv>): Promise<LogoutRequest | undefined> {
  const params = c.req.method === 'GET' ? new URL(c.req.url).searchParams : await readFormBody(c);
  if (hasDuplicate(params, 'id_token_hint') || hasDuplicate(params, 'client_id')) {
    return undefined;
  }
  if (hasDuplicate(params, 'post_logout_redirect_uri') || hasDuplicate(params, 'state')) {
    return undefined;
  }
  return {
    idTokenHint: emptyToUndefined(params.get('id_token_hint')),
    clientId: emptyToUndefined(params.get('client_id')),
    postLogoutRedirectUri: emptyToUndefined(params.get('post_logout_redirect_uri')),
    state: emptyToUndefined(params.get('state')),
  };
}

async function readFormBody(c: Context<AppEnv>): Promise<URLSearchParams> {
  const contentType = c.req.header('content-type') ?? '';
  if (c.req.method === 'GET') {
    return new URL(c.req.url).searchParams;
  }
  if (!contentType.includes('application/x-www-form-urlencoded')) {
    return new URLSearchParams();
  }
  const bindings = nodeBindings(c);
  if (bindings === undefined) {
    const text = await c.req.text();
    return new URLSearchParams(text);
  }
  return new URLSearchParams(await readIncomingBody(bindings.incoming));
}

async function readPendingLogout(
  redis: Redis,
  pendingId: string,
): Promise<PendingLogout | undefined> {
  const raw = await redis.get(`oidc:logout:${pendingId}`);
  if (raw === null) {
    return undefined;
  }
  try {
    const parsed: unknown = JSON.parse(raw);
    if (typeof parsed !== 'object' || parsed === null) {
      return undefined;
    }
    return parsed as PendingLogout;
  } catch {
    return undefined;
  }
}

async function currentSessionId(c: Context<AppEnv>): Promise<string | undefined> {
  const token = readSessionToken(c);
  if (token === undefined) {
    return undefined;
  }
  const loaded = await loadSessionByToken({
    db: c.get('db'),
    redis: c.get('redis'),
    token,
  });
  return loaded?.session.id;
}

async function loadSessionById(db: Database, sessionId: string) {
  const rows = await db
    .select()
    .from(sessions)
    .where(and(eq(sessions.id, sessionId), isNull(sessions.revokedAt)))
    .limit(1);
  return rows[0];
}

function redirectAfterLogout(
  c: Context<AppEnv>,
  postLogoutRedirectUri: string,
  state: string | undefined,
): Response {
  const url = new URL(postLogoutRedirectUri);
  if (state !== undefined) {
    url.searchParams.set('state', state);
  }
  return c.redirect(url.toString(), 302);
}

function oauthError(c: Context<AppEnv>, status: 400, error: string): Response {
  c.header('Cache-Control', 'no-store');
  return c.json({ error }, status);
}

function hasDuplicate(params: URLSearchParams, name: string): boolean {
  return params.getAll(name).length > 1;
}

function emptyToUndefined(value: string | null): string | undefined {
  if (value === null || value.length === 0) {
    return undefined;
  }
  return value;
}

function escapeHtml(value: string): string {
  return value
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;');
}

function trimSlash(origin: string): string {
  return origin.endsWith('/') ? origin.slice(0, -1) : origin;
}

function nodeBindings(c: Context<AppEnv>): HttpBindings | undefined {
  const env = c.env as Partial<HttpBindings> | undefined;
  if (env?.incoming !== undefined && env.outgoing !== undefined) {
    return env as HttpBindings;
  }
  return undefined;
}
