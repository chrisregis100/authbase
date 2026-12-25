import { randomUUID } from 'node:crypto';

import type { EmailTransport, OutboundEmail, SendResult } from './types.js';

export interface ConsoleTransportOptions {
  readonly write?: (chunk: string) => void;
}

/**
 * Local delivery channel. Prints the plain-text body so a developer can open a link without
 * Mailpit. This is stdout of the console transport, not the application logger (`SEC-14`).
 */
export function createConsoleTransport(options: ConsoleTransportOptions = {}): EmailTransport {
  const write = options.write ?? ((chunk: string) => process.stdout.write(chunk));

  return {
    provider: 'console',
    send(message: OutboundEmail): Promise<SendResult> {
      const messageId = `console-${randomUUID()}`;
      write(
        [
          '--- AuthBase email (console) ---',
          `id: ${messageId}`,
          `from: ${message.from}`,
          `to: ${message.to}`,
          `subject: ${message.subject}`,
          '',
          message.text,
          '--- end ---',
          '',
        ].join('\n'),
      );
      return Promise.resolve({ provider: 'console', messageId });
    },
  };
}
