import { pino } from 'pino';
import type { DestinationStream, Logger } from 'pino';

import type { LogLevel } from '../config/env.js';
import { SERVICE_NAME } from '../version.js';
import { toSafeLogError } from './db-error.js';
import { LOG_REDACT_CENSOR, LOG_REDACT_PATHS } from './redact.js';

export type { Logger };

export interface CreateLoggerOptions {
  readonly level: LogLevel;
  readonly destination?: DestinationStream;
}

export function createLogger(options: CreateLoggerOptions): Logger {
  return pino(
    {
      level: options.level,
      base: { service: SERVICE_NAME },
      timestamp: pino.stdTimeFunctions.isoTime,
      redact: {
        paths: [...LOG_REDACT_PATHS],
        censor: LOG_REDACT_CENSOR,
      },
      serializers: {
        err: toSafeLogError,
        error: toSafeLogError,
      },
    },
    options.destination,
  );
}
