export { EmailError } from './errors.js';
export type { EmailErrorCode } from './errors.js';

export {
  DEFAULT_EMAIL_FROM,
  DEFAULT_SMTP_HOST,
  DEFAULT_SMTP_PORT,
  EMAIL_PROVIDERS,
  loadEmailConfig,
} from './config.js';
export type { EmailConfig, EmailProvider, SmtpConfig } from './config.js';

export { createMailer, createMailerFromEnv } from './mailer.js';
export type { Mailer, MailerOptions, RecipientInput } from './mailer.js';

export { createEmailTransport } from './transports/create.js';
export type { CreateTransportOptions } from './transports/create.js';
export { createConsoleTransport } from './transports/console.js';
export type { ConsoleTransportOptions } from './transports/console.js';
export { createSmtpTransport, smtpConnectionOptions } from './transports/smtp.js';
export type { SmtpConnectionOptions, SmtpTransportOptions } from './transports/smtp.js';
export { createFetchResendClient, createResendTransport } from './transports/resend.js';
export type { ResendClient, ResendTransportOptions } from './transports/resend.js';
export type { EmailTransport, OutboundEmail, SendResult } from './transports/types.js';

export {
  EMAIL_TEMPLATE_IDS,
  renderAccountLocked,
  renderEmailVerification,
  renderExistingAccount,
  renderPasswordChanged,
  renderPasswordReset,
  renderPasswordResetConfirmation,
} from './render.js';
export type {
  EmailTemplateId,
  RenderAccountLockedInput,
  RenderEmailVerificationInput,
  RenderExistingAccountInput,
  RenderPasswordChangedInput,
  RenderPasswordResetConfirmationInput,
  RenderPasswordResetInput,
  RenderedEmail,
} from './render.js';

export { sendOutOfBand } from './out-of-band.js';
export { redactForLog, redactString } from './redact.js';
export type { EmailLogFields, EmailLogger } from './logger.js';
export { escapeHtml, sanitizeDisplayName } from './escape.js';
