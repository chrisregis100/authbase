import { escapeHtml } from '../escape.js';

export interface EmailLayoutContent {
  readonly preview: string;
  readonly heading: string;
  readonly bodyHtml: string;
  readonly bodyText: string;
}

export interface RenderedTemplate {
  readonly html: string;
  readonly text: string;
}

export function greeting(name: string | undefined): string {
  return name === undefined ? 'Bonjour,' : `Bonjour ${name},`;
}

export function actionButton(href: string, label: string): string {
  const safeHref = escapeHtml(href);
  const safeLabel = escapeHtml(label);
  return `<p style="margin:0 0 16px"><a href="${safeHref}" style="background-color:#18181b;border-radius:6px;color:#ffffff;display:inline-block;font-size:16px;font-weight:600;padding:12px 20px;text-decoration:none">${safeLabel}</a></p>`;
}

export function fallbackLink(href: string): string {
  const safeHref = escapeHtml(href);
  return `<p style="color:#3f3f46;font-size:13px;line-height:20px;margin:16px 0 0;word-break:break-all">Si le bouton ne fonctionne pas, copiez ce lien dans votre navigateur&nbsp;: <a href="${safeHref}">${safeHref}</a></p>`;
}

export function paragraph(text: string): string {
  return `<p style="color:#27272a;font-size:16px;line-height:24px;margin:0 0 16px">${escapeHtml(text)}</p>`;
}

export function renderLayout(content: EmailLayoutContent): RenderedTemplate {
  const preview = escapeHtml(content.preview);
  const heading = escapeHtml(content.heading);
  const html = `<!DOCTYPE html>
<html lang="fr">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>${heading}</title>
  </head>
  <body style="background-color:#f4f4f5;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;margin:0;padding:24px 0">
    <div style="display:none;max-height:0;overflow:hidden">${preview}</div>
    <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="border-collapse:collapse">
      <tr>
        <td align="center">
          <table role="presentation" width="560" cellpadding="0" cellspacing="0" style="background-color:#ffffff;border:1px solid #e4e4e7;border-radius:8px;border-collapse:collapse;max-width:560px;width:100%">
            <tr>
              <td style="padding:32px 28px">
                <h1 style="color:#18181b;font-size:22px;font-weight:600;line-height:28px;margin:0 0 16px">${heading}</h1>
                ${content.bodyHtml}
                <hr style="border:none;border-top:1px solid #e4e4e7;margin:24px 0 16px" />
                <p style="color:#52525b;font-size:13px;line-height:20px;margin:0">AuthBase — cet email a été envoyé automatiquement. Ne répondez pas à ce message.</p>
              </td>
            </tr>
          </table>
        </td>
      </tr>
    </table>
  </body>
</html>`;

  const text = `${content.heading}

${content.bodyText}

—
AuthBase — cet email a été envoyé automatiquement. Ne répondez pas à ce message.
`;

  return { html, text };
}
