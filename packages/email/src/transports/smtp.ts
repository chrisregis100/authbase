import nodemailer from 'nodemailer';
import type { Transporter } from 'nodemailer';

import type { SmtpConfig } from '../config.js';
import { EmailError } from '../errors.js';

import type { EmailTransport, OutboundEmail, SendResult } from './types.js';

export interface SmtpTransportOptions {
  readonly smtp: SmtpConfig;
  readonly transporter?: Transporter;
}

export function createSmtpTransport(options: SmtpTransportOptions): EmailTransport {
  const transporter =
    options.transporter ??
    nodemailer.createTransport({
      host: options.smtp.host,
      port: options.smtp.port,
      secure: options.smtp.port === 465,
      ...(options.smtp.user !== undefined && options.smtp.pass !== undefined
        ? { auth: { user: options.smtp.user, pass: options.smtp.pass } }
        : {}),
    });

  return {
    provider: 'smtp',
    async send(message: OutboundEmail): Promise<SendResult> {
      try {
        const info: unknown = await transporter.sendMail({
          from: message.from,
          to: message.to,
          subject: message.subject,
          html: message.html,
          text: message.text,
        });
        return { provider: 'smtp', messageId: readSmtpMessageId(info) };
      } catch {
        throw new EmailError('DELIVERY_FAILED', 'SMTP delivery failed');
      }
    },
  };
}

function readSmtpMessageId(info: unknown): string {
  if (info !== null && typeof info === 'object' && 'messageId' in info) {
    const messageId = info.messageId;
    if (typeof messageId === 'string' && messageId.length > 0) {
      return messageId;
    }
  }
  return 'smtp-unknown';
}
