import { actionButton, fallbackLink, greeting, paragraph, renderLayout } from './layout.js';
import type { RenderedTemplate } from './layout.js';

export const EMAIL_VERIFICATION_SUBJECT = 'Confirmez votre adresse email AuthBase';

export function renderEmailVerificationTemplate(input: {
  readonly name?: string;
  readonly verifyUrl: string;
}): RenderedTemplate {
  const hello = greeting(input.name);
  return renderLayout({
    preview: 'Confirmez votre adresse email pour activer votre compte AuthBase.',
    heading: 'Confirmez votre adresse email',
    bodyHtml: [
      paragraph(hello),
      paragraph(
        'Confirmez votre adresse email pour activer votre compte AuthBase. Ce lien expire dans 24 heures.',
      ),
      actionButton(input.verifyUrl, 'Confirmer mon adresse email'),
      fallbackLink(input.verifyUrl),
      paragraph("Si vous n'avez pas créé de compte AuthBase, ignorez cet email."),
    ].join(''),
    bodyText: [
      hello,
      '',
      'Confirmez votre adresse email pour activer votre compte AuthBase. Ce lien expire dans 24 heures.',
      '',
      `Confirmer mon adresse email : ${input.verifyUrl}`,
      '',
      "Si vous n'avez pas créé de compte AuthBase, ignorez cet email.",
    ].join('\n'),
  });
}
