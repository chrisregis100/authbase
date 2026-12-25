import type { Database, DatabaseConnection, Session, User } from '@authbase/db';
import type { Mailer } from '@authbase/email';
import type { Redis } from 'ioredis';
import type { Logger } from 'pino';

import type { IdpEnv } from './config/env.js';
import type { AuthRuntime } from './services/password-suite.js';

export type RequestProto = 'http' | 'https';

export interface AppVariables {
  requestId: string;
  logger: Logger;
  clientIp: string;
  requestProto: RequestProto;
  requestHost: string;
  tcpPeer: string;
  db: Database;
  redis: Redis;
  env: IdpEnv;
  mailer: Mailer;
  authRuntime: AuthRuntime;
  currentSession: { session: Session; user: User } | undefined;
}

export interface AppEnv {
  Variables: AppVariables;
}

export interface AppRuntime {
  readonly env: IdpEnv;
  readonly logger: Logger;
  readonly database: DatabaseConnection;
  readonly redis: Redis;
  readonly startedAtMs: number;
}
