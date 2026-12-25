import nodemailer from 'nodemailer';
import type { Transporter } from 'nodemailer';

import type { SmtpConfig } from '../config.js';
import { EmailError } from '../errors.js';

import type { EmailTransport, OutboundEmail, SendResult } from './types.js';

export interface SmtpTransportOptions {
  readonly smtp: SmtpConfig;
  readonly transporter?: Transporter;
}

const LOCAL_SMTP_HOSTS = new Set(['localhost', '127.0.0.1', '::1']);

export interface SmtpConnectionOptions {
  readonly host: string;
  readonly port: number;
  readonly secure: boolean;
  readonly requireTLS?: boolean;
  readonly auth?: { readonly user: string; readonly pass: string };
}

export function smtpConnectionOptions(smtp: SmtpConfig): SmtpConnectionOptions {
  const hasUser = smtp.user !== undefined;
  const hasPass = smtp.pass !== undefined;
  if (hasUser !== hasPass) {
    throw new EmailError(
      'INVALID_CONFIG',
      'SMTP_USER and SMTP_PASS must both be set or both be omitted',
    );
  }

  const secure = smtp.port === 465;
  const requireTls = hasUser && !secure && !LOCAL_SMTP_HOSTS.has(smtp.host);

  return {
    host: smtp.host,
    port: smtp.port,
    secure,
    ...(requireTls ? { requireTLS: true } : {}),
    ...(smtp.user !== undefined && smtp.pass !== undefined
      ? { auth: { user: smtp.user, pass: smtp.pass } }
      : {}),
  };
}

export function createSmtpTransport(options: SmtpTransportOptions): EmailTransport {
  const connection = smtpConnectionOptions(options.smtp);
  const transporter = options.transporter ?? nodemailer.createTransport(connection);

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
