import { escapeHtml } from '../escape.js';

import { actionButton, greeting, paragraph, renderLayout } from './layout.js';
import type { RenderedTemplate } from './layout.js';

export const EXISTING_ACCOUNT_SUBJECT = 'Tentative d’inscription avec votre adresse AuthBase';

export function renderExistingAccountTemplate(input: {
  readonly name?: string;
  readonly loginUrl: string;
  readonly resetUrl: string;
}): RenderedTemplate {
  const hello = greeting(input.name);
  const resetHref = escapeHtml(input.resetUrl);
  return renderLayout({
    preview: 'Une tentative d’inscription a utilisé votre adresse email AuthBase.',
    heading: 'Tentative d’inscription',
    bodyHtml: [
      paragraph(hello),
      paragraph(
        'Quelqu’un a tenté de créer un compte AuthBase avec cette adresse email. Un compte existe déjà. Si c’était vous, connectez-vous ou réinitialisez votre mot de passe.',
      ),
      actionButton(input.loginUrl, 'Se connecter'),
      `<p style="color:#3f3f46;font-size:13px;line-height:20px;margin:16px 0 0">Mot de passe oublié&nbsp;: <a href="${resetHref}">${resetHref}</a></p>`,
      paragraph('Si vous n’êtes pas à l’origine de cette tentative, ignorez cet email.'),
    ].join(''),
    bodyText: [
      hello,
      '',
      'Quelqu’un a tenté de créer un compte AuthBase avec cette adresse email. Un compte existe déjà. Si c’était vous, connectez-vous ou réinitialisez votre mot de passe.',
      '',
      `Se connecter : ${input.loginUrl}`,
      `Mot de passe oublié : ${input.resetUrl}`,
      '',
      'Si vous n’êtes pas à l’origine de cette tentative, ignorez cet email.',
    ].join('\n'),
  });
}
