export interface ConformanceConfig {
  readonly enabled: boolean;
  readonly idpOrigin: string;
  readonly publicOrigin: string;
  readonly mailpitOrigin: string;
  readonly redisUrl: string;
  readonly redisKeyPrefix: string;
  readonly logFile: string | undefined;
  readonly userEmail: string;
  readonly userPassword: string;
  readonly adminEmail: string;
  readonly adminPassword: string;
  readonly demoApp1ClientId: string;
  readonly demoApp1ClientSecret: string;
  readonly demoApp1RedirectUri: string;
  readonly demoApp2ClientId: string;
}

export function loadConformanceConfig(env: NodeJS.ProcessEnv = process.env): ConformanceConfig {
  return {
    enabled: env.AUTHBASE_CONFORMANCE === '1',
    idpOrigin: env.AUTHBASE_IDP_ORIGIN ?? 'http://127.0.0.1:4000',
    publicOrigin: env.AUTHBASE_PUBLIC_ORIGIN ?? 'http://127.0.0.1:4000',
    mailpitOrigin: env.AUTHBASE_MAILPIT_ORIGIN ?? 'http://127.0.0.1:8025',
    redisUrl: env.REDIS_URL ?? 'redis://127.0.0.1:6379',
    redisKeyPrefix: env.REDIS_KEY_PREFIX ?? 'authbase',
    logFile: emptyToUndefined(env.AUTHBASE_IDP_LOG_FILE),
    userEmail: 'user@authbase.local',
    userPassword: 'authbase-user-dev-password',
    adminEmail: 'admin@authbase.local',
    adminPassword: 'authbase-admin-dev-password',
    demoApp1ClientId: 'demo-app-1',
    demoApp1ClientSecret: 'ab_sec_local_dev_demo_app_1_client_secret_devlocal',
    demoApp1RedirectUri: 'http://localhost:3001/api/auth/callback',
    demoApp2ClientId: 'demo-app-2',
  };
}

function emptyToUndefined(value: string | undefined): string | undefined {
  if (value === undefined || value.trim().length === 0) {
    return undefined;
  }
  return value;
}
