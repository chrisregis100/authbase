import { sanitizeDisplayName } from './escape.js';
import { ACCOUNT_LOCKED_SUBJECT, renderAccountLockedTemplate } from './templates/account-locked.js';
import {
  EMAIL_VERIFICATION_SUBJECT,
  renderEmailVerificationTemplate,
} from './templates/email-verification.js';
import {
  EXISTING_ACCOUNT_SUBJECT,
  renderExistingAccountTemplate,
} from './templates/existing-account.js';
import {
  PASSWORD_CHANGED_SUBJECT,
  renderPasswordChangedTemplate,
} from './templates/password-changed.js';
import {
  PASSWORD_RESET_CONFIRMATION_SUBJECT,
  renderPasswordResetConfirmationTemplate,
} from './templates/password-reset-confirmation.js';
import { PASSWORD_RESET_SUBJECT, renderPasswordResetTemplate } from './templates/password-reset.js';
import { assertSafeActionUrl } from './urls.js';

export const EMAIL_TEMPLATE_IDS = [
  'email-verification',
  'existing-account',
  'password-reset',
  'password-reset-confirmation',
  'password-changed',
  'account-locked',
] as const;

export type EmailTemplateId = (typeof EMAIL_TEMPLATE_IDS)[number];

export interface RenderedEmail {
  readonly template: EmailTemplateId;
  readonly subject: string;
  readonly html: string;
  readonly text: string;
}

export interface RenderEmailVerificationInput {
  readonly name?: string;
  readonly verifyUrl: string;
  readonly nodeEnv?: string;
}

export interface RenderExistingAccountInput {
  readonly name?: string;
  readonly loginUrl: string;
  readonly resetUrl: string;
  readonly nodeEnv?: string;
}

export interface RenderPasswordResetInput {
  readonly name?: string;
  readonly resetUrl: string;
  readonly nodeEnv?: string;
}

export interface RenderPasswordResetConfirmationInput {
  readonly name?: string;
  readonly loginUrl: string;
  readonly nodeEnv?: string;
}

export interface RenderPasswordChangedInput {
  readonly name?: string;
  readonly resetUrl: string;
  readonly nodeEnv?: string;
}

export interface RenderAccountLockedInput {
  readonly name?: string;
  readonly resetUrl: string;
  readonly nodeEnv?: string;
}

export function renderEmailVerification(
  input: RenderEmailVerificationInput,
): Promise<RenderedEmail> {
  return settle(() => {
    const verifyUrl = assertSafeActionUrl(input.verifyUrl, input.nodeEnv ?? 'development').href;
    const rendered = renderEmailVerificationTemplate({
      name: sanitizeDisplayName(input.name),
      verifyUrl,
    });
    return {
      template: 'email-verification',
      subject: EMAIL_VERIFICATION_SUBJECT,
      ...rendered,
    };
  });
}

export function renderExistingAccount(input: RenderExistingAccountInput): Promise<RenderedEmail> {
  return settle(() => {
    const nodeEnv = input.nodeEnv ?? 'development';
    const loginUrl = assertSafeActionUrl(input.loginUrl, nodeEnv).href;
    const resetUrl = assertSafeActionUrl(input.resetUrl, nodeEnv).href;
    const rendered = renderExistingAccountTemplate({
      name: sanitizeDisplayName(input.name),
      loginUrl,
      resetUrl,
    });
    return {
      template: 'existing-account',
      subject: EXISTING_ACCOUNT_SUBJECT,
      ...rendered,
    };
  });
}

export function renderPasswordReset(input: RenderPasswordResetInput): Promise<RenderedEmail> {
  return settle(() => {
    const resetUrl = assertSafeActionUrl(input.resetUrl, input.nodeEnv ?? 'development').href;
    const rendered = renderPasswordResetTemplate({
      name: sanitizeDisplayName(input.name),
      resetUrl,
    });
    return {
      template: 'password-reset',
      subject: PASSWORD_RESET_SUBJECT,
      ...rendered,
    };
  });
}

export function renderPasswordResetConfirmation(
  input: RenderPasswordResetConfirmationInput,
): Promise<RenderedEmail> {
  return settle(() => {
    const loginUrl = assertSafeActionUrl(input.loginUrl, input.nodeEnv ?? 'development').href;
    const rendered = renderPasswordResetConfirmationTemplate({
      name: sanitizeDisplayName(input.name),
      loginUrl,
    });
    return {
      template: 'password-reset-confirmation',
      subject: PASSWORD_RESET_CONFIRMATION_SUBJECT,
      ...rendered,
    };
  });
}

export function renderPasswordChanged(input: RenderPasswordChangedInput): Promise<RenderedEmail> {
  return settle(() => {
    const resetUrl = assertSafeActionUrl(input.resetUrl, input.nodeEnv ?? 'development').href;
    const rendered = renderPasswordChangedTemplate({
      name: sanitizeDisplayName(input.name),
      resetUrl,
    });
    return {
      template: 'password-changed',
      subject: PASSWORD_CHANGED_SUBJECT,
      ...rendered,
    };
  });
}

export function renderAccountLocked(input: RenderAccountLockedInput): Promise<RenderedEmail> {
  return settle(() => {
    const resetUrl = assertSafeActionUrl(input.resetUrl, input.nodeEnv ?? 'development').href;
    const rendered = renderAccountLockedTemplate({
      name: sanitizeDisplayName(input.name),
      resetUrl,
    });
    return {
      template: 'account-locked',
      subject: ACCOUNT_LOCKED_SUBJECT,
      ...rendered,
    };
  });
}

function settle<T>(compute: () => T): Promise<T> {
  try {
    return Promise.resolve(compute());
  } catch (error) {
    return Promise.reject(error instanceof Error ? error : new Error('Email rendering failed'));
  }
}
