import type { EmailConfig } from './config.js';
import { loadEmailConfig } from './config.js';
import { EmailError } from './errors.js';
import type { EmailLogger } from './logger.js';
import { silentLogger } from './logger.js';
import { sendOutOfBand } from './out-of-band.js';
import { toSafeLogError } from './redact.js';
import {
  renderAccountLocked,
  renderEmailVerification,
  renderExistingAccount,
  renderPasswordChanged,
  renderPasswordReset,
  renderPasswordResetConfirmation,
} from './render.js';
import type {
  RenderAccountLockedInput,
  RenderEmailVerificationInput,
  RenderExistingAccountInput,
  RenderPasswordChangedInput,
  RenderPasswordResetConfirmationInput,
  RenderPasswordResetInput,
  RenderedEmail,
} from './render.js';
import { createEmailTransport } from './transports/create.js';
import type { CreateTransportOptions } from './transports/create.js';
import type { EmailTransport, SendResult } from './transports/types.js';
import { assertRecipientEmail } from './urls.js';

export interface MailerOptions {
  readonly from: string;
  readonly nodeEnv: string;
  readonly transport: EmailTransport;
  readonly logger?: EmailLogger;
}

export interface RecipientInput {
  readonly to: string;
  readonly name?: string;
}

export interface Mailer {
  readonly provider: EmailTransport['provider'];
  sendEmailVerification(
    input: RecipientInput & Omit<RenderEmailVerificationInput, 'name' | 'nodeEnv'>,
  ): Promise<SendResult>;
  sendExistingAccountNotice(
    input: RecipientInput & Omit<RenderExistingAccountInput, 'name' | 'nodeEnv'>,
  ): Promise<SendResult>;
  sendPasswordReset(
    input: RecipientInput & Omit<RenderPasswordResetInput, 'name' | 'nodeEnv'>,
  ): Promise<SendResult>;
  sendPasswordResetConfirmation(
    input: RecipientInput & Omit<RenderPasswordResetConfirmationInput, 'name' | 'nodeEnv'>,
  ): Promise<SendResult>;
  sendPasswordChangedAlert(
    input: RecipientInput & Omit<RenderPasswordChangedInput, 'name' | 'nodeEnv'>,
  ): Promise<SendResult>;
  sendAccountLockedAlert(
    input: RecipientInput & Omit<RenderAccountLockedInput, 'name' | 'nodeEnv'>,
  ): Promise<SendResult>;
  sendAccountLockedAlertOutOfBand(
    input: RecipientInput & Omit<RenderAccountLockedInput, 'name' | 'nodeEnv'>,
  ): void;
}

export function createMailer(options: MailerOptions): Mailer {
  const logger = options.logger ?? silentLogger;

  async function deliver(to: string, rendered: RenderedEmail): Promise<SendResult> {
    const recipient = assertRecipientEmail(to);
    try {
      const result = await options.transport.send({
        from: options.from,
        to: recipient,
        subject: rendered.subject,
        html: rendered.html,
        text: rendered.text,
      });
      logger.info(
        { template: rendered.template, provider: result.provider, messageId: result.messageId },
        'email sent',
      );
      return result;
    } catch (error) {
      logger.error(
        {
          template: rendered.template,
          provider: options.transport.provider,
          err: toSafeLogError(error),
        },
        'email delivery failed',
      );
      if (error instanceof EmailError) {
        throw error;
      }
      throw new EmailError('DELIVERY_FAILED', 'Email delivery failed');
    }
  }

  const mailer: Mailer = {
    provider: options.transport.provider,
    sendEmailVerification(input) {
      return renderEmailVerification({
        name: input.name,
        verifyUrl: input.verifyUrl,
        nodeEnv: options.nodeEnv,
      }).then((rendered) => deliver(input.to, rendered));
    },
    sendExistingAccountNotice(input) {
      return renderExistingAccount({
        name: input.name,
        loginUrl: input.loginUrl,
        resetUrl: input.resetUrl,
        nodeEnv: options.nodeEnv,
      }).then((rendered) => deliver(input.to, rendered));
    },
    sendPasswordReset(input) {
      return renderPasswordReset({
        name: input.name,
        resetUrl: input.resetUrl,
        nodeEnv: options.nodeEnv,
      }).then((rendered) => deliver(input.to, rendered));
    },
    sendPasswordResetConfirmation(input) {
      return renderPasswordResetConfirmation({
        name: input.name,
        loginUrl: input.loginUrl,
        nodeEnv: options.nodeEnv,
      }).then((rendered) => deliver(input.to, rendered));
    },
    sendPasswordChangedAlert(input) {
      return renderPasswordChanged({
        name: input.name,
        resetUrl: input.resetUrl,
        nodeEnv: options.nodeEnv,
      }).then((rendered) => deliver(input.to, rendered));
    },
    sendAccountLockedAlert(input) {
      return renderAccountLocked({
        name: input.name,
        resetUrl: input.resetUrl,
        nodeEnv: options.nodeEnv,
      }).then((rendered) => deliver(input.to, rendered));
    },
    sendAccountLockedAlertOutOfBand(input) {
      sendOutOfBand(() => mailer.sendAccountLockedAlert(input), logger);
    },
  };

  return mailer;
}

export function createMailerFromEnv(
  env: NodeJS.ProcessEnv = process.env,
  options: CreateTransportOptions & { readonly logger?: EmailLogger } = {},
): Mailer {
  const config: EmailConfig = loadEmailConfig(env);
  return createMailer({
    from: config.from,
    nodeEnv: config.nodeEnv,
    transport: createEmailTransport(config, options),
    logger: options.logger,
  });
}
