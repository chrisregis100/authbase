import { actionButton, greeting, paragraph, renderLayout } from './layout.js';
import type { RenderedTemplate } from './layout.js';

export const PASSWORD_CHANGED_SUBJECT = 'Votre mot de passe AuthBase a été modifié';

export function renderPasswordChangedTemplate(input: {
  readonly name?: string;
  readonly resetUrl: string;
}): RenderedTemplate {
  const hello = greeting(input.name);
  return renderLayout({
    preview: 'Le mot de passe de votre compte AuthBase a été modifié.',
    heading: 'Mot de passe modifié',
    bodyHtml: [
      paragraph(hello),
      paragraph(
        'Le mot de passe de votre compte AuthBase a été modifié. Les autres sessions actives ont été fermées.',
      ),
      paragraph(
        'Si vous n’êtes pas à l’origine de ce changement, réinitialisez votre mot de passe immédiatement.',
      ),
      actionButton(input.resetUrl, 'Réinitialiser le mot de passe'),
    ].join(''),
    bodyText: [
      hello,
      '',
      'Le mot de passe de votre compte AuthBase a été modifié. Les autres sessions actives ont été fermées.',
      '',
      'Si vous n’êtes pas à l’origine de ce changement, réinitialisez votre mot de passe immédiatement.',
      '',
      `Réinitialiser le mot de passe : ${input.resetUrl}`,
    ].join('\n'),
  });
}
