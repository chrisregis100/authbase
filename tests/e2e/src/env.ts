export interface E2eEnv {
  readonly origin: string;
  readonly demoApp1: string;
  readonly demoApp2: string;
  readonly mailpitOrigin: string;
  readonly userEmail: string;
  readonly userPassword: string;
  readonly adminEmail: string;
  readonly adminPassword: string;
}

export function loadE2eEnv(env: NodeJS.ProcessEnv = process.env): E2eEnv {
  return {
    origin: env.AUTHBASE_E2E_ORIGIN ?? 'http://localhost:3000',
    demoApp1: env.DEMO_APP_1_ORIGIN ?? 'http://localhost:3001',
    demoApp2: env.DEMO_APP_2_ORIGIN ?? 'http://localhost:3002',
    mailpitOrigin: env.AUTHBASE_MAILPIT_ORIGIN ?? 'http://127.0.0.1:8025',
    userEmail: 'user@authbase.local',
    userPassword: 'authbase-user-dev-password',
    adminEmail: 'admin@authbase.local',
    adminPassword: 'authbase-admin-dev-password',
  };
}

export const INVALID_CREDENTIALS_MESSAGE =
  'Identifiants invalides. Après plusieurs essais, attendez ou réinitialisez le mot de passe.';
