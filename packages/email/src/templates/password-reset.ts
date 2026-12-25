import { actionButton, fallbackLink, greeting, paragraph, renderLayout } from './layout.js';
import type { RenderedTemplate } from './layout.js';

export const PASSWORD_RESET_SUBJECT = 'Réinitialisez votre mot de passe AuthBase';

export function renderPasswordResetTemplate(input: {
  readonly name?: string;
  readonly resetUrl: string;
}): RenderedTemplate {
  const hello = greeting(input.name);
  return renderLayout({
    preview: 'Réinitialisez votre mot de passe AuthBase. Ce lien expire dans 30 minutes.',
    heading: 'Réinitialisez votre mot de passe',
    bodyHtml: [
      paragraph(hello),
      paragraph(
        'Une demande de réinitialisation de mot de passe a été faite pour votre compte AuthBase. Ce lien expire dans 30 minutes.',
      ),
      actionButton(input.resetUrl, 'Choisir un nouveau mot de passe'),
      fallbackLink(input.resetUrl),
      paragraph(
        'Si vous n’avez pas demandé cette réinitialisation, ignorez cet email. Votre mot de passe actuel reste inchangé.',
      ),
    ].join(''),
    bodyText: [
      hello,
      '',
      'Une demande de réinitialisation de mot de passe a été faite pour votre compte AuthBase. Ce lien expire dans 30 minutes.',
      '',
      `Choisir un nouveau mot de passe : ${input.resetUrl}`,
      '',
      'Si vous n’avez pas demandé cette réinitialisation, ignorez cet email. Votre mot de passe actuel reste inchangé.',
    ].join('\n'),
  });
}
