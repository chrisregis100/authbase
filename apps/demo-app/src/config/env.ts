import { findRedirectUriViolation } from '@authbase/sdk';
import { z } from 'zod';

export const NODE_ENVS = ['development', 'test', 'production'] as const;
export type NodeEnv = (typeof NODE_ENVS)[number];

export const THEME_COLORS = ['blue', 'emerald'] as const;
export type ThemeColor = (typeof THEME_COLORS)[number];

const HEX_32_BYTES = /^[0-9a-fA-F]{64}$/;

export interface DemoEnv {
  readonly nodeEnv: NodeEnv;
  readonly host: string;
  readonly port: number;
  readonly appName: string;
  readonly themeColor: ThemeColor;
  readonly issuer: string;
  readonly clientId: string;
  readonly clientSecret: string;
  readonly redirectUri: string;
  readonly postLogoutRedirectUri: string;
  readonly sessionSecret: string;
  readonly cookiePrefix: string;
}

export class EnvValidationError extends Error {
  readonly keys: readonly string[];

  constructor(keys: readonly string[]) {
    super('Invalid environment');
    this.name = 'EnvValidationError';
    this.keys = keys;
  }
}

const rawEnvSchema = z.object({
  NODE_ENV: z.enum(NODE_ENVS).default('development'),
  HOST: z.string().trim().min(1).default('0.0.0.0'),
  PORT: z.coerce.number().int().min(1).max(65_535).default(3001),
  APP_NAME: z.string().trim().min(1),
  APP_THEME_COLOR: z.enum(THEME_COLORS).default('blue'),
  AUTHBASE_ISSUER: z.string().trim().min(1),
  AUTHBASE_CLIENT_ID: z.string().trim().min(1),
  AUTHBASE_CLIENT_SECRET: z.string().trim().min(1),
  AUTHBASE_REDIRECT_URI: z.string().trim().min(1),
  AUTHBASE_POST_LOGOUT_REDIRECT_URI: z.string().trim().min(1),
  DEMO_SESSION_SECRET: z.string().trim().min(1),
  AUTHBASE_COOKIE_PREFIX: z.string().trim().min(1).optional(),
});

const BUILD_FALLBACK_ENV: NodeJS.ProcessEnv = {
  NODE_ENV: 'development',
  HOST: '0.0.0.0',
  PORT: '3001',
  APP_NAME: 'Demo App 1 (Tiers)',
  APP_THEME_COLOR: 'blue',
  AUTHBASE_ISSUER: 'https://auth.authbase.local',
  AUTHBASE_CLIENT_ID: 'demo-app-1',
  AUTHBASE_CLIENT_SECRET: 'ab_sec_local_dev_demo_app_1_client_secret_devlocal',
  AUTHBASE_REDIRECT_URI: 'http://localhost:3001/api/auth/callback',
  AUTHBASE_POST_LOGOUT_REDIRECT_URI: 'http://localhost:3001',
  DEMO_SESSION_SECRET: 'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc',
};

export function loadEnv(source: NodeJS.ProcessEnv = process.env): DemoEnv {
  try {
    return parseDemoEnv(source);
  } catch (error) {
    if (isBuildPhase() && error instanceof EnvValidationError) {
      // `next build` sets NODE_ENV=production and has no runtime secrets.
      return parseDemoEnv(BUILD_FALLBACK_ENV);
    }
    throw error;
  }
}

function isBuildPhase(): boolean {
  return process.env.NEXT_PHASE === 'phase-production-build';
}

function parseDemoEnv(source: NodeJS.ProcessEnv): DemoEnv {
  const parsed = rawEnvSchema.safeParse(prepareEnv(source));
  const keys = new Set<string>();

  if (!parsed.success) {
    for (const issue of parsed.error.issues) {
      const key = issue.path[0];
      if (typeof key === 'string') {
        keys.add(key);
      }
    }
    throw new EnvValidationError([...keys].sort());
  }

  const data = parsed.data;
  const allowInsecureLoopback = data.NODE_ENV !== 'production';

  if (!isIssuerUrl(data.AUTHBASE_ISSUER, allowInsecureLoopback)) {
    keys.add('AUTHBASE_ISSUER');
  }
  if (findRedirectUriViolation(data.AUTHBASE_REDIRECT_URI, { allowInsecureLoopback }) !== null) {
    keys.add('AUTHBASE_REDIRECT_URI');
  }
  if (
    findRedirectUriViolation(data.AUTHBASE_POST_LOGOUT_REDIRECT_URI, { allowInsecureLoopback }) !==
    null
  ) {
    keys.add('AUTHBASE_POST_LOGOUT_REDIRECT_URI');
  }
  if (!HEX_32_BYTES.test(data.DEMO_SESSION_SECRET)) {
    keys.add('DEMO_SESSION_SECRET');
  }
  if (data.NODE_ENV === 'production') {
    if (!data.AUTHBASE_ISSUER.startsWith('https://')) {
      keys.add('AUTHBASE_ISSUER');
    }
    if (!data.AUTHBASE_REDIRECT_URI.startsWith('https://')) {
      keys.add('AUTHBASE_REDIRECT_URI');
    }
    if (!data.AUTHBASE_POST_LOGOUT_REDIRECT_URI.startsWith('https://')) {
      keys.add('AUTHBASE_POST_LOGOUT_REDIRECT_URI');
    }
  }

  if (keys.size > 0) {
    throw new EnvValidationError([...keys].sort());
  }

  return {
    nodeEnv: data.NODE_ENV,
    host: data.HOST,
    port: data.PORT,
    appName: data.APP_NAME,
    themeColor: data.APP_THEME_COLOR,
    issuer: data.AUTHBASE_ISSUER,
    clientId: data.AUTHBASE_CLIENT_ID,
    clientSecret: data.AUTHBASE_CLIENT_SECRET,
    redirectUri: data.AUTHBASE_REDIRECT_URI,
    postLogoutRedirectUri: data.AUTHBASE_POST_LOGOUT_REDIRECT_URI,
    sessionSecret: data.DEMO_SESSION_SECRET,
    cookiePrefix: data.AUTHBASE_COOKIE_PREFIX ?? cookiePrefixForClient(data.AUTHBASE_CLIENT_ID),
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

export function cookiePrefixForClient(clientId: string): string {
  const safe = clientId.replace(/[^A-Za-z0-9]/g, '_');
  return `${safe}_rp_`;
}

function prepareEnv(source: NodeJS.ProcessEnv): Record<string, string | undefined> {
  const prepared: Record<string, string | undefined> = {};
  for (const [key, value] of Object.entries(source)) {
    if (value === undefined) {
      continue;
    }
    const trimmed = value.trim();
    prepared[key] = trimmed === '' ? undefined : trimmed;
  }
  return prepared;
}

function isIssuerUrl(value: string, allowInsecureLoopback: boolean): boolean {
  try {
    const url = new URL(value);
    if (
      url.username !== '' ||
      url.password !== '' ||
      url.pathname !== '/' ||
      url.search !== '' ||
      url.hash !== '' ||
      value.endsWith('/')
    ) {
      return false;
    }
    if (url.protocol === 'https:') {
      return true;
    }
    return (
      allowInsecureLoopback &&
      url.protocol === 'http:' &&
      (url.hostname === 'localhost' || url.hostname === '127.0.0.1')
    );
  } catch {
    return false;
  }
}
