import { z } from 'zod';

import { parseTrustedProxyPeers, TrustedPeerList } from './net/cidr';

export const NODE_ENVS = ['development', 'test', 'production'] as const;
export type NodeEnv = (typeof NODE_ENVS)[number];

export interface WebEnv {
  readonly nodeEnv: NodeEnv;
  readonly host: string;
  readonly port: number;
  readonly publicOrigin: string;
  readonly cookieSecure: boolean;
  readonly trustProxy: boolean;
  readonly trustedProxyPeers: TrustedPeerList;
  readonly idpApiInternalUrl: string | undefined;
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
  PORT: z.coerce.number().int().min(1).max(65_535).default(3000),
  AUTHBASE_PUBLIC_ORIGIN: z.string().trim().min(1),
  AUTHBASE_COOKIE_SECURE: booleanFromEnv.default(true),
  TRUST_PROXY: booleanFromEnv.default(true),
  TRUSTED_PROXY_PEERS: z.string().optional(),
  IDP_API_INTERNAL_URL: z.string().trim().min(1).optional(),
});

export function loadEnv(source: NodeJS.ProcessEnv = process.env): WebEnv {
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
  const trustProxy =
    data?.TRUST_PROXY ?? (prepared.TRUST_PROXY === undefined || prepared.TRUST_PROXY === 'true');
  const trustedProxyPeers = readTrustedProxyPeers(trustProxy, prepared.TRUSTED_PROXY_PEERS, keys);

  if (data !== undefined) {
    if (!isOriginUrl(data.AUTHBASE_PUBLIC_ORIGIN)) {
      keys.add('AUTHBASE_PUBLIC_ORIGIN');
    }
    if (data.IDP_API_INTERNAL_URL !== undefined && !isHttpUrl(data.IDP_API_INTERNAL_URL)) {
      keys.add('IDP_API_INTERNAL_URL');
    }
    if (data.NODE_ENV === 'production') {
      if (!data.AUTHBASE_PUBLIC_ORIGIN.startsWith('https://')) {
        keys.add('AUTHBASE_PUBLIC_ORIGIN');
      }
      if (!data.AUTHBASE_COOKIE_SECURE) {
        keys.add('AUTHBASE_COOKIE_SECURE');
      }
    }
  }

  if (keys.size > 0 || data === undefined) {
    throw new EnvValidationError([...keys].toSorted());
  }

  return {
    nodeEnv: data.NODE_ENV,
    host: data.HOST,
    port: data.PORT,
    publicOrigin: data.AUTHBASE_PUBLIC_ORIGIN,
    cookieSecure: data.AUTHBASE_COOKIE_SECURE,
    trustProxy: data.TRUST_PROXY,
    trustedProxyPeers,
    idpApiInternalUrl: data.IDP_API_INTERNAL_URL,
  };
}

export function formatEnvFailure(error: EnvValidationError): string {
  return `Invalid environment: ${error.keys.join(', ')}\n`;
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

function isOriginUrl(value: string): boolean {
  try {
    const url = new URL(value);
    return url.origin === value && (url.protocol === 'https:' || url.protocol === 'http:');
  } catch {
    return false;
  }
}

function isHttpUrl(value: string): boolean {
  try {
    const url = new URL(value);
    return (
      (url.protocol === 'https:' || url.protocol === 'http:') &&
      url.username === '' &&
      url.password === ''
    );
  } catch {
    return false;
  }
}
