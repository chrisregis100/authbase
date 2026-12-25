import { EmailError } from '../errors.js';

import type { EmailTransport, OutboundEmail, SendResult } from './types.js';

const RESEND_EMAILS_URL = 'https://api.resend.com/emails';

export interface ResendClient {
  emails: {
    send(payload: {
      from: string;
      to: string;
      subject: string;
      html: string;
      text: string;
    }): Promise<{ data: { id: string } | null; error: { message: string } | null }>;
  };
}

export interface ResendTransportOptions {
  readonly apiKey: string;
  readonly client?: ResendClient;
}

export function createResendTransport(options: ResendTransportOptions): EmailTransport {
  const client = options.client ?? createFetchResendClient(options.apiKey);

  return {
    provider: 'resend',
    async send(message: OutboundEmail): Promise<SendResult> {
      try {
        const result = await client.emails.send({
          from: message.from,
          to: message.to,
          subject: message.subject,
          html: message.html,
          text: message.text,
        });
        if (result.error !== null || result.data === null) {
          throw new EmailError('DELIVERY_FAILED', 'Resend delivery failed');
        }
        return { provider: 'resend', messageId: result.data.id };
      } catch (error) {
        if (error instanceof EmailError) {
          throw error;
        }
        throw new EmailError('DELIVERY_FAILED', 'Resend delivery failed');
      }
    },
  };
}

export function createFetchResendClient(apiKey: string): ResendClient {
  return {
    emails: {
      async send(payload) {
        const response = await fetch(RESEND_EMAILS_URL, {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${apiKey}`,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            from: payload.from,
            to: [payload.to],
            subject: payload.subject,
            html: payload.html,
            text: payload.text,
          }),
        });

        const body: unknown = await response.json().catch(() => null);
        if (!response.ok) {
          return { data: null, error: { message: 'Resend delivery failed' } };
        }
        const id = readMessageId(body);
        if (id === undefined) {
          return { data: null, error: { message: 'Resend delivery failed' } };
        }
        return { data: { id }, error: null };
      },
    },
  };
}

function readMessageId(body: unknown): string | undefined {
  if (body !== null && typeof body === 'object' && 'id' in body && typeof body.id === 'string') {
    return body.id.length > 0 ? body.id : undefined;
  }
  return undefined;
}
