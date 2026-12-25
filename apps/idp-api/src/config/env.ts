import { z } from 'zod';

import { parseTrustedProxyPeers, TrustedPeerList } from '../net/cidr.js';

export const NODE_ENVS = ['development', 'test', 'production'] as const;
export type NodeEnv = (typeof NODE_ENVS)[number];

export const LOG_LEVELS = ['debug', 'info', 'warn', 'error'] as const;
export type LogLevel = (typeof LOG_LEVELS)[number];

export const EMAIL_PROVIDERS = ['resend', 'smtp', 'console'] as const;
export type EmailProvider = (typeof EMAIL_PROVIDERS)[number];

const HEX_32_BYTES = /^[0-9a-fA-F]{64}$/;
const MASTER_KEY_NAME = /^MASTER_ENCRYPTION_KEY_V([1-9][0-9]*)$/;
const ARGON2_MIN = 19_456;
const ARGON2_MAX = 262_144;

export interface SmtpEnv {
  readonly host: string;
  readonly port: number;
  readonly user?: string;
  readonly pass?: string;
}

export interface IdpEnv {
  readonly nodeEnv: NodeEnv;
  readonly host: string;
  readonly port: number;
  readonly issuer: string;
  readonly publicOrigin: string;
  readonly cookieSecure: boolean;
  readonly trustProxy: boolean;
  readonly trustedProxyPeers: TrustedPeerList;
  readonly databaseUrl: string;
  readonly redisUrl: string;
  readonly redisKeyPrefix: string;
  readonly masterKeys: ReadonlyMap<number, Uint8Array>;
  readonly activeEncryptionKeyVersion: number;
  readonly cookieSigningSecrets: readonly string[];
  readonly clientSecretPepper: Uint8Array;
  readonly oidcAccessTokenTtlSec: number;
  readonly oidcIdTokenTtlSec: number;
  readonly oidcRefreshTokenAbsTtlSec: number;
  readonly oidcRefreshTokenIdleTtlSec: number;
  readonly argon2MemoryCostKib: number;
  readonly argon2OtherMemoryCostsKib: readonly number[];
  readonly requireAdminMfa: boolean;
  readonly emailProvider: EmailProvider;
  readonly emailFrom: string;
  readonly resendApiKey?: string;
  readonly smtp?: SmtpEnv;
  readonly logLevel: LogLevel;
}

export class EnvValidationError extends Error {
  readonly keys: readonly string[];

  constructor(keys: readonly string[]) {
    super('Invalid environment');
    this.name = 'EnvValidationError';
    this.keys = keys;
  }
}

const booleanFromEnv = z.enum(['true', 'false']).transform((value) => value === 'true');

const rawEnvSchema = z.object({
  NODE_ENV: z.enum(NODE_ENVS).default('development'),
  HOST: z.string().trim().min(1).default('0.0.0.0'),
  PORT: z.coerce.number().int().min(1).max(65_535).default(4000),
  AUTHBASE_ISSUER: z.string().trim().min(1),
  AUTHBASE_PUBLIC_ORIGIN: z.string().trim().min(1),
  AUTHBASE_COOKIE_SECURE: booleanFromEnv.default(true),
  TRUST_PROXY: booleanFromEnv.default(true),
  TRUSTED_PROXY_PEERS: z.string().optional(),
  DATABASE_URL: z.string().trim().min(1),
  REDIS_URL: z.string().trim().min(1),
  REDIS_KEY_PREFIX: z.string().trim().min(1).default('authbase'),
  ACTIVE_ENCRYPTION_KEY_VERSION: z.coerce.number().int().min(1).default(1),
  COOKIE_SIGNING_SECRET: z.string().min(1),
  CLIENT_SECRET_PEPPER: z.string().regex(HEX_32_BYTES),
  OIDC_ACCESS_TOKEN_TTL_SEC: z.coerce.number().int().min(300).max(900).default(900),
  OIDC_ID_TOKEN_TTL_SEC: z.coerce.number().int().min(300).max(900).default(900),
  OIDC_REFRESH_TOKEN_ABS_TTL_SEC: z.coerce.number().int().min(1).default(2_592_000),
  OIDC_REFRESH_TOKEN_IDLE_TTL_SEC: z.coerce.number().int().min(1).default(1_209_600),
  ARGON2_MEMORY_COST_KIB: z.coerce.number().int().min(ARGON2_MIN).max(ARGON2_MAX).default(65_536),
  ARGON2_OTHER_MEMORY_COSTS_KIB: z.string().optional(),
  REQUIRE_ADMIN_MFA: booleanFromEnv.default(false),
  EMAIL_PROVIDER: z.enum(EMAIL_PROVIDERS).default('smtp'),
  RESEND_API_KEY: z.string().optional(),
  SMTP_HOST: z.string().trim().min(1).default('localhost'),
  SMTP_PORT: z.coerce.number().int().min(1).max(65_535).default(1025),
  SMTP_USER: z.string().optional(),
  SMTP_PASS: z.string().optional(),
  EMAIL_FROM: z.string().trim().min(3).max(320).default('AuthBase <no-reply@authbase.local>'),
  LOG_LEVEL: z.enum(LOG_LEVELS).default('info'),
});

export function loadEnv(source: NodeJS.ProcessEnv = process.env): IdpEnv {
  const prepared = prepareEnv(source);
  const parsed = rawEnvSchema.safeParse(prepared);
  const keys = new Set<string>();

  if (!parsed.success) {
    for (const issue of parsed.error.issues) {
      const key = issue.path[0];
      keys.add(typeof key === 'string' ? key : 'NODE_ENV');
    }
  }

  const data = parsed.success ? parsed.data : undefined;
  const masterKeys = readMasterKeys(source, keys);
  const trustProxy =
    data?.TRUST_PROXY ?? (prepared.TRUST_PROXY === undefined || prepared.TRUST_PROXY === 'true');
  const trustedProxyPeers = readTrustedProxyPeers(trustProxy, prepared.TRUSTED_PROXY_PEERS, keys);
  const cookieSigningSecrets = readCookieSecrets(prepared.COOKIE_SIGNING_SECRET, keys);
  const argon2Other = readArgon2OtherCosts(
    prepared.ARGON2_OTHER_MEMORY_COSTS_KIB,
    data?.ARGON2_MEMORY_COST_KIB ?? 65_536,
    keys,
  );

  if (data !== undefined) {
    collectUrlIssues(data, keys);
    collectEmailIssues(data, keys);
    collectProductionIssues(data, keys);
    if (!masterKeys.has(data.ACTIVE_ENCRYPTION_KEY_VERSION)) {
      keys.add('ACTIVE_ENCRYPTION_KEY_VERSION');
      keys.add(`MASTER_ENCRYPTION_KEY_V${data.ACTIVE_ENCRYPTION_KEY_VERSION}`);
    }
    if ((data.SMTP_USER === undefined) !== (data.SMTP_PASS === undefined)) {
      keys.add('SMTP_USER');
      keys.add('SMTP_PASS');
    }
  }

  if (keys.size > 0 || data === undefined) {
    throw new EnvValidationError([...keys].toSorted());
  }

  return {
    nodeEnv: data.NODE_ENV,
    host: data.HOST,
    port: data.PORT,
    issuer: data.AUTHBASE_ISSUER,
    publicOrigin: data.AUTHBASE_PUBLIC_ORIGIN,
    cookieSecure: data.AUTHBASE_COOKIE_SECURE,
    trustProxy: data.TRUST_PROXY,
    trustedProxyPeers,
    databaseUrl: data.DATABASE_URL,
    redisUrl: data.REDIS_URL,
    redisKeyPrefix: data.REDIS_KEY_PREFIX,
    masterKeys,
    activeEncryptionKeyVersion: data.ACTIVE_ENCRYPTION_KEY_VERSION,
    cookieSigningSecrets,
    clientSecretPepper: Uint8Array.from(Buffer.from(data.CLIENT_SECRET_PEPPER, 'hex')),
    oidcAccessTokenTtlSec: data.OIDC_ACCESS_TOKEN_TTL_SEC,
    oidcIdTokenTtlSec: data.OIDC_ID_TOKEN_TTL_SEC,
    oidcRefreshTokenAbsTtlSec: data.OIDC_REFRESH_TOKEN_ABS_TTL_SEC,
    oidcRefreshTokenIdleTtlSec: data.OIDC_REFRESH_TOKEN_IDLE_TTL_SEC,
    argon2MemoryCostKib: data.ARGON2_MEMORY_COST_KIB,
    argon2OtherMemoryCostsKib: argon2Other,
    requireAdminMfa: data.REQUIRE_ADMIN_MFA,
    emailProvider: data.EMAIL_PROVIDER,
    emailFrom: data.EMAIL_FROM,
    ...(data.EMAIL_PROVIDER === 'resend' && data.RESEND_API_KEY !== undefined
      ? { resendApiKey: data.RESEND_API_KEY }
      : {}),
    ...(data.EMAIL_PROVIDER === 'smtp'
      ? {
          smtp: {
            host: data.SMTP_HOST,
            port: data.SMTP_PORT,
            ...(data.SMTP_USER !== undefined && data.SMTP_PASS !== undefined
              ? { user: data.SMTP_USER, pass: data.SMTP_PASS }
              : {}),
          },
        }
      : {}),
    logLevel: data.LOG_LEVEL,
  };
}

export function formatEnvFailure(error: EnvValidationError): string {
  return `Invalid environment: ${error.keys.join(', ')}\n`;
}

export function exitOnInvalidEnv(
  error: unknown,
  write: (chunk: string) => void = (chunk) => {
    process.stderr.write(chunk);
  },
  exit: (code: number) => never = (code) => process.exit(code),
): never {
  if (error instanceof EnvValidationError) {
    write(formatEnvFailure(error));
  } else {
    write('Invalid environment\n');
  }
  return exit(1);
}

function prepareEnv(source: NodeJS.ProcessEnv): Record<string, string | undefined> {
  const prepared: Record<string, string | undefined> = {};
  for (const [key, value] of Object.entries(source)) {
    prepared[key] = emptyToUndefined(value);
  }
  return prepared;
}

function emptyToUndefined(value: string | undefined): string | undefined {
  if (value === undefined) {
    return undefined;
  }
  const trimmed = value.trim();
  return trimmed.length === 0 ? undefined : trimmed;
}

function readMasterKeys(source: NodeJS.ProcessEnv, keys: Set<string>): Map<number, Uint8Array> {
  const masterKeys = new Map<number, Uint8Array>();
  for (const [name, value] of Object.entries(source)) {
    const match = MASTER_KEY_NAME.exec(name);
    if (match === null) {
      continue;
    }
    const version = Number(match[1]);
    const trimmed = emptyToUndefined(value);
    if (trimmed === undefined || !HEX_32_BYTES.test(trimmed)) {
      keys.add(name);
      continue;
    }
    masterKeys.set(version, Uint8Array.from(Buffer.from(trimmed, 'hex')));
  }
  if (!masterKeys.has(1) && emptyToUndefined(source.MASTER_ENCRYPTION_KEY_V1) === undefined) {
    keys.add('MASTER_ENCRYPTION_KEY_V1');
  }
  return masterKeys;
}

function readTrustedProxyPeers(
  trustProxy: boolean,
  raw: string | undefined,
  keys: Set<string>,
): TrustedPeerList {
  if (!trustProxy) {
    if (raw === undefined || raw.trim().length === 0) {
      return new TrustedPeerList([]);
    }
    const parsed = parseTrustedProxyPeers(raw);
    if ('error' in parsed) {
      keys.add(parsed.error);
      return new TrustedPeerList([]);
    }
    return parsed;
  }

  const parsed = parseTrustedProxyPeers(raw);
  if ('error' in parsed) {
    keys.add('TRUSTED_PROXY_PEERS');
    return new TrustedPeerList([]);
  }
  return parsed;
}

function readCookieSecrets(raw: string | undefined, keys: Set<string>): string[] {
  if (raw === undefined) {
    keys.add('COOKIE_SIGNING_SECRET');
    return [];
  }
  const secrets = raw.split(',').map((part) => part.trim());
  if (secrets.length === 0 || secrets.some((secret) => Buffer.byteLength(secret, 'utf8') < 32)) {
    keys.add('COOKIE_SIGNING_SECRET');
  }
  return secrets;
}

function readArgon2OtherCosts(
  raw: string | undefined,
  configured: number,
  keys: Set<string>,
): number[] {
  if (raw === undefined) {
    return [];
  }
  const values: number[] = [];
  for (const token of raw.split(',')) {
    const trimmed = token.trim();
    if (!/^[0-9]+$/.test(trimmed)) {
      keys.add('ARGON2_OTHER_MEMORY_COSTS_KIB');
      return [];
    }
    values.push(Number(trimmed));
  }
  const unique = new Set(values);
  if (
    values.length > 3 ||
    unique.size !== values.length ||
    values.some((value) => value < ARGON2_MIN || value > ARGON2_MAX || value === configured)
  ) {
    keys.add('ARGON2_OTHER_MEMORY_COSTS_KIB');
    return [];
  }
  return values;
}

function collectUrlIssues(data: z.infer<typeof rawEnvSchema>, keys: Set<string>): void {
  if (!isIssuerUrl(data.AUTHBASE_ISSUER)) {
    keys.add('AUTHBASE_ISSUER');
  }
  if (!isOriginUrl(data.AUTHBASE_PUBLIC_ORIGIN)) {
    keys.add('AUTHBASE_PUBLIC_ORIGIN');
  }
  if (!isPostgresUrl(data.DATABASE_URL)) {
    keys.add('DATABASE_URL');
  }
  if (!isRedisUrl(data.REDIS_URL)) {
    keys.add('REDIS_URL');
  }
}

function collectEmailIssues(data: z.infer<typeof rawEnvSchema>, keys: Set<string>): void {
  if (/[\r\n]/.test(data.EMAIL_FROM)) {
    keys.add('EMAIL_FROM');
  }
  if (data.EMAIL_PROVIDER === 'resend' && (data.RESEND_API_KEY?.length ?? 0) === 0) {
    keys.add('RESEND_API_KEY');
  }
}

function collectProductionIssues(data: z.infer<typeof rawEnvSchema>, keys: Set<string>): void {
  if (data.NODE_ENV !== 'production') {
    return;
  }
  if (!data.AUTHBASE_ISSUER.startsWith('https://')) {
    keys.add('AUTHBASE_ISSUER');
  }
  if (!data.AUTHBASE_PUBLIC_ORIGIN.startsWith('https://')) {
    keys.add('AUTHBASE_PUBLIC_ORIGIN');
  }
  if (!data.AUTHBASE_COOKIE_SECURE) {
    keys.add('AUTHBASE_COOKIE_SECURE');
  }
  if (!databaseUrlUsesTls(data.DATABASE_URL)) {
    keys.add('DATABASE_URL');
  }
  if (!data.REDIS_URL.startsWith('rediss://')) {
    keys.add('REDIS_URL');
  }
}

function isIssuerUrl(value: string): boolean {
  try {
    const url = new URL(value);
    return (
      (url.protocol === 'https:' || url.protocol === 'http:') &&
      url.username === '' &&
      url.password === '' &&
      url.pathname === '/' &&
      url.search === '' &&
      url.hash === '' &&
      !value.endsWith('/')
    );
  } catch {
    return false;
  }
}

function isOriginUrl(value: string): boolean {
  try {
    const url = new URL(value);
    return url.origin === value && (url.protocol === 'https:' || url.protocol === 'http:');
  } catch {
    return false;
  }
}

function isPostgresUrl(value: string): boolean {
  return value.startsWith('postgres://') || value.startsWith('postgresql://');
}

function isRedisUrl(value: string): boolean {
  return value.startsWith('redis://') || value.startsWith('rediss://');
}

function databaseUrlUsesTls(value: string): boolean {
  try {
    const url = new URL(value);
    const mode = url.searchParams.get('sslmode');
    return mode === 'require' || mode === 'verify-ca' || mode === 'verify-full';
  } catch {
    return false;
  }
}
