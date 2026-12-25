import { actionButton, greeting, paragraph, renderLayout } from './layout.js';
import type { RenderedTemplate } from './layout.js';

export const PASSWORD_RESET_CONFIRMATION_SUBJECT = 'Votre mot de passe AuthBase a été réinitialisé';

export function renderPasswordResetConfirmationTemplate(input: {
  readonly name?: string;
  readonly loginUrl: string;
}): RenderedTemplate {
  const hello = greeting(input.name);
  return renderLayout({
    preview: 'Votre mot de passe AuthBase a été réinitialisé. Toutes les sessions ont été fermées.',
    heading: 'Mot de passe réinitialisé',
    bodyHtml: [
      paragraph(hello),
      paragraph(
        'Le mot de passe de votre compte AuthBase a été réinitialisé. Toutes les sessions actives ont été fermées.',
      ),
      actionButton(input.loginUrl, 'Se connecter'),
      paragraph(
        'Si vous n’êtes pas à l’origine de ce changement, réinitialisez à nouveau votre mot de passe immédiatement.',
      ),
    ].join(''),
    bodyText: [
      hello,
      '',
      'Le mot de passe de votre compte AuthBase a été réinitialisé. Toutes les sessions actives ont été fermées.',
      '',
      `Se connecter : ${input.loginUrl}`,
      '',
      'Si vous n’êtes pas à l’origine de ce changement, réinitialisez à nouveau votre mot de passe immédiatement.',
    ].join('\n'),
  });
}
