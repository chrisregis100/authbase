import type { EmailLogger, EmailLogFields } from '../src/logger.js';
import type { EmailTransport, OutboundEmail, SendResult } from '../src/transports/types.js';

export const VERIFY_URL = 'https://auth.authbase.local/verify-email?token=verify-secret-token';
export const RESET_URL = 'https://auth.authbase.local/reset-password?token=reset-secret-token';
export const LOGIN_URL = 'https://auth.authbase.local/login';
export const FORGOT_URL = 'https://auth.authbase.local/forgot-password';
export const TOKEN_VERIFY = 'verify-secret-token';
export const TOKEN_RESET = 'reset-secret-token';

export interface RecordedLog {
  readonly level: 'info' | 'error';
  readonly fields: EmailLogFields;
  readonly message: string;
}

export function createRecordingLogger(): EmailLogger & { readonly records: RecordedLog[] } {
  const records: RecordedLog[] = [];
  return {
    records,
    info(fields, message) {
      records.push({ level: 'info', fields, message });
    },
    error(fields, message) {
      records.push({ level: 'error', fields, message });
    },
  };
}

export function createMemoryTransport(
  provider: EmailTransport['provider'] = 'console',
): EmailTransport & { readonly sent: OutboundEmail[] } {
  const sent: OutboundEmail[] = [];
  return {
    provider,
    sent,
    send(message: OutboundEmail): Promise<SendResult> {
      sent.push(message);
      return Promise.resolve({ provider, messageId: `mem-${String(sent.length)}` });
    },
  };
}

export function logsContainSecret(records: readonly RecordedLog[], secret: string): boolean {
  return JSON.stringify(records).includes(secret);
}
