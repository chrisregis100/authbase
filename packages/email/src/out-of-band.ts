import type { EmailLogger } from './logger.js';
import { silentLogger } from './logger.js';
import { toSafeLogError } from './redact.js';

/**
 * Starts `task` and returns immediately. Failures are logged without secrets (`SEC-14`) and never
 * thrown to the caller, so an HTTP handler can answer before delivery finishes (`FR-AUTH-05`).
 */
export function sendOutOfBand(
  task: () => Promise<unknown>,
  logger: EmailLogger = silentLogger,
): void {
  void Promise.resolve()
    .then(task)
    .catch((error: unknown) => {
      logger.error({ err: toSafeLogError(error) }, 'email delivery failed');
    });
}
