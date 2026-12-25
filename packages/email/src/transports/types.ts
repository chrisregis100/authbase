import type { EmailProvider } from '../config.js';

export interface OutboundEmail {
  readonly from: string;
  readonly to: string;
  readonly subject: string;
  readonly html: string;
  readonly text: string;
}

export interface SendResult {
  readonly provider: EmailProvider;
  readonly messageId: string;
}

export interface EmailTransport {
  readonly provider: EmailProvider;
  send(message: OutboundEmail): Promise<SendResult>;
}
