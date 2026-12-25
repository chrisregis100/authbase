import { actionButton, greeting, paragraph, renderLayout } from './layout.js';
import type { RenderedTemplate } from './layout.js';

export const ACCOUNT_LOCKED_SUBJECT = 'Alerte de sécurité AuthBase';

/**
 * Phase 1 lockout alert (`FR-AUTH-05`, A28). The body states that the account was locked after
 * several attempts and that the holder must wait or reset the password. It never includes a token,
 * a lock duration, or an attempt count.
 */
export function renderAccountLockedTemplate(input: {
  readonly name?: string;
  readonly resetUrl: string;
}): RenderedTemplate {
  const hello = greeting(input.name);
  return renderLayout({
    preview:
      'Votre compte AuthBase a été verrouillé après plusieurs essais. Attendez ou réinitialisez le mot de passe.',
    heading: 'Compte verrouillé',
    bodyHtml: [
      paragraph(hello),
      paragraph(
        'Votre compte AuthBase a été verrouillé après plusieurs essais de connexion. Attendez ou réinitialisez votre mot de passe.',
      ),
      paragraph('Si vous n’êtes pas à l’origine de ces essais, réinitialisez votre mot de passe.'),
      actionButton(input.resetUrl, 'Réinitialiser le mot de passe'),
    ].join(''),
    bodyText: [
      hello,
      '',
      'Votre compte AuthBase a été verrouillé après plusieurs essais de connexion. Attendez ou réinitialisez votre mot de passe.',
      '',
      'Si vous n’êtes pas à l’origine de ces essais, réinitialisez votre mot de passe.',
      '',
      `Réinitialiser le mot de passe : ${input.resetUrl}`,
    ].join('\n'),
  });
}
