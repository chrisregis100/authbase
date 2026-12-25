const HTML_ESCAPES: Record<string, string> = {
  '&': '&amp;',
  '<': '&lt;',
  '>': '&gt;',
  '"': '&quot;',
  "'": '&#39;',
};

export function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/g, (character) => HTML_ESCAPES[character] ?? character);
}

export function sanitizeDisplayName(name: string | undefined): string | undefined {
  if (name === undefined) {
    return undefined;
  }
  let cleaned = '';
  for (const character of name) {
    const code = character.charCodeAt(0);
    if (code >= 32 && code !== 127) {
      cleaned += character;
    }
  }
  cleaned = cleaned.trim();
  if (cleaned.length === 0) {
    return undefined;
  }
  return cleaned.slice(0, 100);
}
