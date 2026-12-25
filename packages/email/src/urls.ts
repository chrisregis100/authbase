import { EmailError } from './errors.js';

const LOCAL_HOSTS = new Set(['localhost', '127.0.0.1']);

export function assertSafeActionUrl(url: string, nodeEnv: string): URL {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw new EmailError('INVALID_ARGUMENT', 'Action URL must be an absolute URL');
  }

  if (parsed.username !== '' || parsed.password !== '') {
    throw new EmailError('INVALID_ARGUMENT', 'Action URL must not contain credentials');
  }

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new EmailError('INVALID_ARGUMENT', 'Action URL must use http or https');
  }

  const isLocalHttp = parsed.protocol === 'http:' && LOCAL_HOSTS.has(parsed.hostname);
  if (parsed.protocol !== 'https:' && !(nodeEnv !== 'production' && isLocalHttp)) {
    throw new EmailError('INVALID_ARGUMENT', 'Action URL must use https');
  }

  return parsed;
}

export function assertRecipientEmail(email: string): string {
  const normalized = email.trim().toLowerCase();
  if (normalized.length === 0 || normalized.length > 254 || !normalized.includes('@')) {
    throw new EmailError('INVALID_ARGUMENT', 'Recipient email is invalid');
  }
  if (normalized.includes(' ') || normalized.includes('\n') || normalized.includes('\r')) {
    throw new EmailError('INVALID_ARGUMENT', 'Recipient email is invalid');
  }
  return normalized;
}
