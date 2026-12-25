import { hashOpaqueToken, verifyClientSecret } from '@authbase/crypto';
import {
  authorizationCodes,
  consents,
  newId,
  oauthClients,
  refreshTokens,
  sessions,
  users,
  type Database,
} from '@authbase/db';
import { and, desc, eq, gt, isNotNull, isNull } from 'drizzle-orm';
import type { Redis } from 'ioredis';
import type { Adapter, AdapterPayload } from 'oidc-provider';

import { loadSessionByToken } from '../services/session.js';
import { accountGrantIndexKey } from './existing-grant.js';
import {
  isGrantRevoked,
  readGrantRevokeReason,
  rememberConsumedCodeGrant,
} from './grant-revoke.js';

const HASHED_MODELS = new Set(['AuthorizationCode', 'AccessToken', 'RefreshToken', 'Session']);
const GRANTABLE_MODELS = new Set(['AuthorizationCode', 'AccessToken', 'RefreshToken']);

export interface OidcAdapterDeps {
  readonly db: Database;
  readonly redis: Redis;
  readonly clientSecretPepper: Uint8Array;
}

export class OidcAdapter implements Adapter {
  readonly #name: string;
  readonly #deps: OidcAdapterDeps;

  constructor(name: string, deps: OidcAdapterDeps) {
    this.#name = name;
    this.#deps = deps;
  }

  async upsert(id: string, payload: AdapterPayload, expiresIn?: number): Promise<void> {
    if (this.#name === 'Client') {
      return;
    }
    if (this.#name === 'Grant' && (await isGrantRevoked(this.#deps.redis, id))) {
      return;
    }
    if (
      typeof payload.grantId === 'string' &&
      GRANTABLE_MODELS.has(this.#name) &&
      (await isGrantRevoked(this.#deps.redis, payload.grantId))
    ) {
      return;
    }
    const storageId = this.#storageId(id);
    const stored = stripSecrets(payload);
    const ttl = expiresIn !== undefined && expiresIn > 0 ? expiresIn : undefined;
    const encoded = JSON.stringify(stored);
    if (ttl === undefined) {
      await this.#deps.redis.set(this.#modelKey(storageId), encoded);
    } else {
      await this.#deps.redis.set(this.#modelKey(storageId), encoded, 'EX', ttl);
    }
    if (typeof payload.uid === 'string' && payload.uid.length > 0) {
      await this.#setIndex(this.#uidKey(payload.uid), storageId, ttl);
    }
    if (typeof payload.grantId === 'string' && GRANTABLE_MODELS.has(this.#name)) {
      await this.#addGrantMember(payload.grantId, storageId, ttl);
    }
    if (this.#name === 'AuthorizationCode') {
      await this.#mirrorAuthorizationCode(id, payload, false);
      if (typeof payload.grantId === 'string' && payload.grantId.length > 0) {
        await rememberConsumedCodeGrant(this.#deps.redis, hashOpaqueToken(id), payload.grantId);
      }
    }
    if (this.#name === 'RefreshToken') {
      await this.#mirrorRefreshToken(id, payload);
    }
    if (this.#name === 'Grant') {
      await this.#indexAccountGrant(id, payload, ttl);
      await this.#mirrorGrant(payload);
    }
  }

  async find(id: string): Promise<AdapterPayload | undefined> {
    if (this.#name === 'Client') {
      return this.#findClient(id);
    }
    if (this.#name === 'Session') {
      return this.#findSession(id);
    }
    if (this.#name === 'Grant' && (await isGrantRevoked(this.#deps.redis, id))) {
      return undefined;
    }
    return this.#restoreJti(await this.#readPayload(this.#storageId(id), id), id);
  }

  findByUserCode(): Promise<undefined> {
    return Promise.resolve(undefined);
  }

  async findByUid(uid: string): Promise<AdapterPayload | undefined> {
    if (this.#name === 'Session') {
      return this.#findSessionByUid(uid);
    }
    const storageId = await this.#deps.redis.get(this.#uidKey(uid));
    if (storageId === null) {
      return undefined;
    }
    const payload = await this.#readPayload(storageId, undefined);
    if (payload === undefined) {
      return undefined;
    }
    return this.#restoreJti(payload, HASHED_MODELS.has(this.#name) ? undefined : storageId);
  }

  async consume(id: string): Promise<void> {
    const storageId = this.#storageId(id);
    const modelKey = this.#modelKey(storageId);
    const raw = await this.#deps.redis.get(modelKey);
    if (raw === null) {
      return;
    }
    const ttl = await this.#deps.redis.ttl(modelKey);
    const lockTtl = ttl > 0 ? ttl : 60;
    const acquired = await this.#deps.redis.set(
      this.#consumeKey(storageId),
      '1',
      'EX',
      lockTtl,
      'NX',
    );
    if (acquired !== 'OK') {
      throw new Error('token already consumed');
    }
    const payload = parsePayload(raw);
    payload.consumed = Math.floor(Date.now() / 1000);
    if (ttl > 0) {
      await this.#deps.redis.set(modelKey, JSON.stringify(payload), 'EX', ttl);
    } else {
      await this.#deps.redis.set(modelKey, JSON.stringify(payload));
    }
    if (this.#name === 'AuthorizationCode') {
      await this.#deps.db
        .update(authorizationCodes)
        .set({
          consumedAt: new Date(),
          ...(typeof payload.grantId === 'string' && payload.grantId.length > 0
            ? { grantId: payload.grantId }
            : {}),
        })
        .where(
          and(
            eq(authorizationCodes.codeHash, hashOpaqueToken(id)),
            isNull(authorizationCodes.consumedAt),
          ),
        );
      if (typeof payload.grantId === 'string' && payload.grantId.length > 0) {
        await rememberConsumedCodeGrant(this.#deps.redis, hashOpaqueToken(id), payload.grantId);
      }
    }
    if (this.#name === 'RefreshToken') {
      await this.#deps.db
        .update(refreshTokens)
        .set({ rotatedAt: new Date() })
        .where(
          and(eq(refreshTokens.tokenHash, hashOpaqueToken(id)), isNull(refreshTokens.rotatedAt)),
        );
    }
  }

  async destroy(id: string): Promise<void> {
    const storageId = this.#storageId(id);
    const raw = await this.#deps.redis.get(this.#modelKey(storageId));
    await this.#deps.redis.del(this.#modelKey(storageId));
    if (raw === null) {
      return;
    }
    const payload = parsePayload(raw);
    if (typeof payload.uid === 'string') {
      await this.#deps.redis.del(this.#uidKey(payload.uid));
    }
    if (this.#name === 'Grant') {
      await this.#dropAccountGrantIndex(id, payload);
    }
  }

  async revokeByGrantId(grantId: string): Promise<void> {
    const members = await this.#deps.redis.smembers(this.#grantKey(grantId));
    if (members.length > 0) {
      await this.#deps.redis.del(...members.map((member) => this.#modelKey(member)));
    }
    await this.#deps.redis.del(this.#grantKey(grantId));
    const familyId = await this.#familyIdForGrant(grantId, false);
    if (familyId !== undefined) {
      const reason = (await readGrantRevokeReason(this.#deps.redis, grantId)) ?? 'client_revoked';
      await this.#deps.db
        .update(refreshTokens)
        .set({ revokedAt: new Date(), revokedReason: reason })
        .where(and(eq(refreshTokens.familyId, familyId), isNull(refreshTokens.revokedAt)));
    }
  }

  #storageId(id: string): string {
    return HASHED_MODELS.has(this.#name) ? hashOpaqueToken(id) : id;
  }

  #modelKey(storageId: string): string {
    return `oidc:${this.#name}:${storageId}`;
  }

  #uidKey(uid: string): string {
    return `oidc:uid:${this.#name}:${uid}`;
  }

  #grantKey(grantId: string): string {
    return `oidc:grant:${grantId}`;
  }

  #consumeKey(storageId: string): string {
    return `oidc:consumed:${this.#name}:${storageId}`;
  }

  async #setIndex(key: string, storageId: string, ttl: number | undefined): Promise<void> {
    if (ttl === undefined) {
      await this.#deps.redis.set(key, storageId);
      return;
    }
    await this.#deps.redis.set(key, storageId, 'EX', ttl);
  }

  async #addGrantMember(
    grantId: string,
    storageId: string,
    ttl: number | undefined,
  ): Promise<void> {
    await this.#deps.redis.sadd(this.#grantKey(grantId), storageId);
    if (ttl !== undefined) {
      const current = await this.#deps.redis.ttl(this.#grantKey(grantId));
      if (current < ttl) {
        await this.#deps.redis.expire(this.#grantKey(grantId), ttl);
      }
    }
  }

  #restoreJti(
    payload: AdapterPayload | undefined,
    jti: string | undefined,
  ): AdapterPayload | undefined {
    if (payload === undefined) {
      return undefined;
    }
    if (typeof payload.jti === 'string' && payload.jti.length > 0) {
      return payload;
    }
    if (jti === undefined || jti.length === 0) {
      return payload;
    }
    return { ...payload, jti };
  }

  async #readPayload(
    storageId: string,
    plaintextId: string | undefined,
  ): Promise<AdapterPayload | undefined> {
    const raw = await this.#deps.redis.get(this.#modelKey(storageId));
    if (raw === null) {
      return undefined;
    }
    const payload = parsePayload(raw);
    if (plaintextId !== undefined && HASHED_MODELS.has(this.#name)) {
      payload.jti = plaintextId;
    }
    return payload;
  }

  async #findClient(clientId: string): Promise<AdapterPayload | undefined> {
    const rows = await this.#deps.db
      .select()
      .from(oauthClients)
      .where(eq(oauthClients.clientId, clientId))
      .limit(1);
    const row = rows[0];
    if (row === undefined || row.status !== 'active') {
      return undefined;
    }
    const payload: AdapterPayload = {
      client_id: row.clientId,
      client_name: row.name,
      redirect_uris: row.redirectUris,
      post_logout_redirect_uris: row.postLogoutRedirectUris,
      grant_types: row.grantTypes,
      response_types: ['code'],
      scope: row.allowedScopes.join(' '),
      token_endpoint_auth_method: row.clientType === 'public' ? 'none' : 'client_secret_basic',
      require_auth_time: true,
    };
    if (row.clientSecretHash !== null) {
      payload.client_secret = row.clientSecretHash;
    }
    return payload;
  }

  async #findSession(token: string): Promise<AdapterPayload | undefined> {
    const loaded = await loadSessionByToken({
      db: this.#deps.db,
      redis: this.#deps.redis,
      token,
    });
    const stored = await this.#readPayload(hashOpaqueToken(token), token);
    if (loaded === undefined) {
      return stored?.accountId === undefined ? stored : undefined;
    }
    const now = Math.floor(Date.now() / 1000);
    const remaining = Math.max(
      1,
      Math.floor((loaded.session.expiresAt.getTime() - Date.now()) / 1000),
    );
    return {
      ...stored,
      jti: token,
      kind: 'Session',
      uid: loaded.session.id,
      accountId: loaded.user.id,
      loginTs: Math.floor(loaded.session.authTime.getTime() / 1000),
      amr: loaded.session.amr,
      acr: loaded.session.amr.includes('otp') ? 'urn:authbase:loa:2' : 'urn:authbase:loa:1',
      iat: stored?.iat ?? now,
      exp: stored?.exp ?? now + remaining,
    };
  }

  async #findSessionByUid(uid: string): Promise<AdapterPayload | undefined> {
    const storageId = await this.#deps.redis.get(this.#uidKey(uid));
    const stored = storageId === null ? undefined : await this.#readPayload(storageId, undefined);
    if (!isUuid(uid)) {
      if (stored === undefined || typeof stored.accountId === 'string') {
        return undefined;
      }
      return stored;
    }
    const rows = await this.#deps.db
      .select({ session: sessions, user: users })
      .from(sessions)
      .innerJoin(users, eq(sessions.userId, users.id))
      .where(
        and(eq(sessions.id, uid), isNull(sessions.revokedAt), gt(sessions.expiresAt, new Date())),
      )
      .limit(1);
    const row = rows[0];
    if (row !== undefined && row.user.status === 'active') {
      const now = Math.floor(Date.now() / 1000);
      const remaining = Math.max(
        1,
        Math.floor((row.session.expiresAt.getTime() - Date.now()) / 1000),
      );
      return {
        ...stored,
        kind: 'Session',
        uid: row.session.id,
        accountId: row.user.id,
        loginTs: Math.floor(row.session.authTime.getTime() / 1000),
        amr: row.session.amr,
        acr: row.session.amr.includes('otp') ? 'urn:authbase:loa:2' : 'urn:authbase:loa:1',
        iat: stored?.iat ?? now,
        exp: stored?.exp ?? now + remaining,
      };
    }
    const knownSession = await this.#deps.db
      .select({ id: sessions.id })
      .from(sessions)
      .where(eq(sessions.id, uid))
      .limit(1);
    if (knownSession[0] !== undefined) {
      return undefined;
    }
    if (stored === undefined || typeof stored.accountId === 'string') {
      return undefined;
    }
    return stored;
  }

  async #mirrorAuthorizationCode(
    code: string,
    payload: AdapterPayload,
    consumed: boolean,
  ): Promise<void> {
    if (
      typeof payload.clientId !== 'string' ||
      typeof payload.accountId !== 'string' ||
      typeof payload.redirectUri !== 'string' ||
      typeof payload.scope !== 'string' ||
      typeof payload.codeChallenge !== 'string'
    ) {
      return;
    }
    const client = await this.#clientRow(payload.clientId);
    const sessionId = await this.#sessionIdFromUid(payload.sessionUid);
    if (client === undefined || sessionId === undefined) {
      return;
    }
    const expiresAt = new Date((payload.exp ?? Math.floor(Date.now() / 1000) + 60) * 1000);
    await this.#deps.db
      .insert(authorizationCodes)
      .values({
        id: newId(),
        codeHash: hashOpaqueToken(code),
        clientId: client.id,
        userId: payload.accountId,
        sessionId,
        redirectUri: payload.redirectUri,
        scope: payload.scope,
        codeChallenge: payload.codeChallenge,
        codeChallengeMethod: 'S256',
        nonce: typeof payload.nonce === 'string' ? payload.nonce : null,
        state: null,
        expiresAt,
        consumedAt: consumed ? new Date() : null,
        grantId: typeof payload.grantId === 'string' ? payload.grantId : null,
      })
      .onConflictDoNothing();
    if (typeof payload.grantId === 'string' && payload.grantId.length > 0) {
      await this.#deps.db
        .update(authorizationCodes)
        .set({ grantId: payload.grantId })
        .where(eq(authorizationCodes.codeHash, hashOpaqueToken(code)));
    }
  }

  async #mirrorRefreshToken(token: string, payload: AdapterPayload): Promise<void> {
    if (
      typeof payload.clientId !== 'string' ||
      typeof payload.accountId !== 'string' ||
      typeof payload.scope !== 'string' ||
      typeof payload.grantId !== 'string'
    ) {
      return;
    }
    const client = await this.#clientRow(payload.clientId);
    if (client === undefined) {
      return;
    }
    const familyId = await this.#familyIdForGrant(payload.grantId, true);
    if (familyId === undefined) {
      return;
    }
    const sessionId = await this.#sessionIdFromUid(payload.sessionUid);
    const expiresAt = new Date((payload.exp ?? Math.floor(Date.now() / 1000) + 1_209_600) * 1000);
    const parent = await this.#latestRotatedParent(familyId);
    await this.#deps.db
      .insert(refreshTokens)
      .values({
        id: newId(),
        tokenHash: hashOpaqueToken(token),
        familyId,
        parentTokenId: parent?.id ?? null,
        clientId: client.id,
        userId: payload.accountId,
        sessionId: sessionId ?? null,
        scope: payload.scope,
        expiresAt,
      })
      .onConflictDoNothing();
  }

  async #indexAccountGrant(
    grantId: string,
    payload: AdapterPayload,
    ttl: number | undefined,
  ): Promise<void> {
    if (typeof payload.accountId !== 'string' || typeof payload.clientId !== 'string') {
      return;
    }
    await this.#setIndex(accountGrantIndexKey(payload.accountId, payload.clientId), grantId, ttl);
  }

  async #dropAccountGrantIndex(grantId: string, payload: AdapterPayload): Promise<void> {
    if (typeof payload.accountId !== 'string' || typeof payload.clientId !== 'string') {
      return;
    }
    const key = accountGrantIndexKey(payload.accountId, payload.clientId);
    const current = await this.#deps.redis.get(key);
    if (current === grantId) {
      await this.#deps.redis.del(key);
    }
  }

  async #latestRotatedParent(familyId: string): Promise<{ id: string } | undefined> {
    const rows = await this.#deps.db
      .select({ id: refreshTokens.id })
      .from(refreshTokens)
      .where(and(eq(refreshTokens.familyId, familyId), isNotNull(refreshTokens.rotatedAt)))
      .orderBy(desc(refreshTokens.rotatedAt))
      .limit(1);
    return rows[0];
  }

  async #mirrorGrant(payload: AdapterPayload): Promise<void> {
    if (typeof payload.accountId !== 'string' || typeof payload.clientId !== 'string') {
      return;
    }
    const client = await this.#clientRow(payload.clientId);
    if (client === undefined) {
      return;
    }
    const scopes = grantScopes(payload);
    if (scopes.length === 0) {
      return;
    }
    await this.#deps.db
      .insert(consents)
      .values({
        id: newId(),
        userId: payload.accountId,
        clientId: client.id,
        scopes,
        grantedAt: new Date(),
        updatedAt: new Date(),
        revokedAt: null,
      })
      .onConflictDoUpdate({
        target: [consents.userId, consents.clientId],
        set: { scopes, updatedAt: new Date() },
        // A grant save must not undo `revokeAuthorizedApp`. Re-consent goes
        // through the interaction upsert, which sets `revokedAt` back to null.
        setWhere: isNull(consents.revokedAt),
      });
  }

  async #clientRow(clientId: string): Promise<{ id: string } | undefined> {
    const rows = await this.#deps.db
      .select({ id: oauthClients.id })
      .from(oauthClients)
      .where(eq(oauthClients.clientId, clientId))
      .limit(1);
    return rows[0];
  }

  async #sessionIdFromUid(sessionUid: string | undefined): Promise<string | undefined> {
    if (sessionUid === undefined || sessionUid.length === 0) {
      return undefined;
    }
    const rows = await this.#deps.db
      .select({ id: sessions.id })
      .from(sessions)
      .where(eq(sessions.id, sessionUid))
      .limit(1);
    return rows[0]?.id;
  }

  async #familyIdForGrant(grantId: string, create: boolean): Promise<string | undefined> {
    const key = `oidc:grant-family:${grantId}`;
    const existing = await this.#deps.redis.get(key);
    if (existing !== null) {
      return existing;
    }
    if (!create) {
      return undefined;
    }
    const familyId = newId();
    await this.#deps.redis.set(key, familyId, 'EX', 30 * 24 * 60 * 60);
    return familyId;
  }
}

export function createOidcAdapterFactory(deps: OidcAdapterDeps): (name: string) => Adapter {
  return (name: string) => new OidcAdapter(name, deps);
}

export async function compareStoredClientSecret(input: {
  readonly db: Database;
  readonly clientId: string;
  readonly presented: string;
  readonly pepper: Uint8Array;
}): Promise<boolean> {
  const rows = await input.db
    .select({
      clientSecretHash: oauthClients.clientSecretHash,
      previousClientSecretHash: oauthClients.previousClientSecretHash,
      previousSecretExpiresAt: oauthClients.previousSecretExpiresAt,
      status: oauthClients.status,
    })
    .from(oauthClients)
    .where(eq(oauthClients.clientId, input.clientId))
    .limit(1);
  const row = rows[0];
  if (row === undefined || row.status !== 'active' || row.clientSecretHash === null) {
    return false;
  }
  if (verifyClientSecret(input.presented, row.clientSecretHash, input.pepper)) {
    return true;
  }
  if (
    row.previousClientSecretHash !== null &&
    row.previousSecretExpiresAt !== null &&
    row.previousSecretExpiresAt.getTime() > Date.now()
  ) {
    return verifyClientSecret(input.presented, row.previousClientSecretHash, input.pepper);
  }
  return false;
}

function stripSecrets(payload: AdapterPayload): AdapterPayload {
  const stored: AdapterPayload = { ...payload };
  delete stored.jti;
  return stored;
}

function parsePayload(raw: string): AdapterPayload {
  return JSON.parse(raw) as AdapterPayload;
}

function isUuid(value: string): boolean {
  return /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(value);
}

function grantScopes(payload: AdapterPayload): string[] {
  const openid = payload.openid;
  if (openid !== undefined && typeof openid === 'object' && openid !== null && 'scope' in openid) {
    const scope = (openid as { scope?: unknown }).scope;
    if (typeof scope === 'string') {
      return scope.split(' ').filter((value) => value.length > 0);
    }
  }
  if (typeof payload.scope === 'string') {
    return payload.scope.split(' ').filter((value) => value.length > 0);
  }
  return ['openid'];
}
