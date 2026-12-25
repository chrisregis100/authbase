import type { Database, DatabaseConnection } from '@authbase/db';
import type { Redis } from 'ioredis';
import type { Logger } from 'pino';

import type { IdpEnv } from './config/env.js';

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
