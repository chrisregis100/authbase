import { z } from 'zod';

import { EmailError } from './errors.js';

const LOCAL_HOSTS = new Set(['localhost', '127.0.0.1']);
const RECIPIENT_EMAIL_MAX_LENGTH = 254;
const recipientEmailSchema = z
  .string()
  .trim()
  .toLowerCase()
  .max(RECIPIENT_EMAIL_MAX_LENGTH)
  .check(z.email());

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
  const parsed = recipientEmailSchema.safeParse(email);
  if (!parsed.success) {
    throw new EmailError('INVALID_ARGUMENT', 'Recipient email is invalid');
  }
  if (/[,;<>\s]/.test(parsed.data)) {
    throw new EmailError('INVALID_ARGUMENT', 'Recipient email is invalid');
  }
  return parsed.data;
}
