import type { EmailConfig } from '../config.js';
import { EmailError } from '../errors.js';

import { createConsoleTransport } from './console.js';
import type { ConsoleTransportOptions } from './console.js';
import { createResendTransport } from './resend.js';
import type { ResendClient } from './resend.js';
import { createSmtpTransport } from './smtp.js';
import type { EmailTransport } from './types.js';
import type { Transporter } from 'nodemailer';

export interface CreateTransportOptions {
  readonly console?: ConsoleTransportOptions;
  readonly resendClient?: ResendClient;
  readonly smtpTransporter?: Transporter;
}

export function createEmailTransport(
  config: EmailConfig,
  options: CreateTransportOptions = {},
): EmailTransport {
  if (config.provider === 'console') {
    return createConsoleTransport(options.console);
  }

  if (config.provider === 'smtp') {
    if (config.smtp === undefined) {
      throw new EmailError('INVALID_CONFIG', 'SMTP configuration is missing');
    }
    return createSmtpTransport({
      smtp: config.smtp,
      ...(options.smtpTransporter !== undefined ? { transporter: options.smtpTransporter } : {}),
    });
  }

  if (config.resendApiKey === undefined || config.resendApiKey.length === 0) {
    throw new EmailError('INVALID_CONFIG', 'RESEND_API_KEY is required when EMAIL_PROVIDER=resend');
  }
  return createResendTransport({
    apiKey: config.resendApiKey,
    ...(options.resendClient !== undefined ? { client: options.resendClient } : {}),
  });
}
