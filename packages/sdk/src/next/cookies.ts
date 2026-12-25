import { createCipheriv, createDecipheriv, createHash, randomBytes } from 'node:crypto';

import { AuthBaseError } from '../errors.js';

const ALGORITHM = 'aes-256-gcm';
const IV_LENGTH_BYTES = 12;
const AUTH_TAG_LENGTH_BYTES = 16;
const MIN_SECRET_BYTES = 32;
const MAX_COOKIE_CHUNK_LENGTH = 3500;
const ENVELOPE_PREFIX = 'v1';

export interface CookieSerializeOptions {
  httpOnly: boolean;
  secure: boolean;
  sameSite: 'lax';
  path: string;
  maxAge: number;
}

export interface CookieRecord {
  name: string;
  value: string;
  options: CookieSerializeOptions;
}

export function assertSessionSecret(sessionSecret: string): Buffer {
  const bytes = Buffer.from(sessionSecret, 'utf8');
  if (bytes.byteLength < MIN_SECRET_BYTES) {
    throw new AuthBaseError('INVALID_CONFIG', 'sessionSecret must be at least 32 bytes');
  }
  return createHash('sha256').update(bytes).digest();
}

export function encryptCookieValue(plaintext: string, key: Buffer, aad: string): string {
  const iv = randomBytes(IV_LENGTH_BYTES);
  const cipher = createCipheriv(ALGORITHM, key, iv, { authTagLength: AUTH_TAG_LENGTH_BYTES });
  cipher.setAAD(Buffer.from(aad, 'utf8'));
  const ciphertext = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return [
    ENVELOPE_PREFIX,
    iv.toString('base64url'),
    tag.toString('base64url'),
    ciphertext.toString('base64url'),
  ].join('.');
}

export function decryptCookieValue(envelope: string, key: Buffer, aad: string): string {
  const parts = envelope.split('.');
  if (parts.length !== 4 || parts[0] !== ENVELOPE_PREFIX) {
    throw new AuthBaseError('INVALID_SESSION', 'Cookie envelope is invalid');
  }
  const ivPart = parts[1];
  const tagPart = parts[2];
  const ciphertextPart = parts[3];
  if (ivPart === undefined || tagPart === undefined || ciphertextPart === undefined) {
    throw new AuthBaseError('INVALID_SESSION', 'Cookie envelope is invalid');
  }
  try {
    const decipher = createDecipheriv(ALGORITHM, key, Buffer.from(ivPart, 'base64url'), {
      authTagLength: AUTH_TAG_LENGTH_BYTES,
    });
    decipher.setAAD(Buffer.from(aad, 'utf8'));
    decipher.setAuthTag(Buffer.from(tagPart, 'base64url'));
    return Buffer.concat([
      decipher.update(Buffer.from(ciphertextPart, 'base64url')),
      decipher.final(),
    ]).toString('utf8');
  } catch {
    throw new AuthBaseError('INVALID_SESSION', 'Cookie decryption failed');
  }
}

export function parseCookieHeader(header: string | null): Map<string, string> {
  const cookies = new Map<string, string>();
  if (header === null || header === '') {
    return cookies;
  }
  for (const part of header.split(';')) {
    const trimmed = part.trim();
    const separator = trimmed.indexOf('=');
    if (separator <= 0) {
      continue;
    }
    const name = trimmed.slice(0, separator);
    const value = trimmed.slice(separator + 1);
    cookies.set(name, value);
  }
  return cookies;
}

export function serializeCookie(record: CookieRecord): string {
  const segments = [
    `${record.name}=${record.value}`,
    `Path=${record.options.path}`,
    `Max-Age=${record.options.maxAge}`,
    'SameSite=Lax',
  ];
  if (record.options.httpOnly) {
    segments.push('HttpOnly');
  }
  if (record.options.secure) {
    segments.push('Secure');
  }
  return segments.join('; ');
}

export function cookieBaseName(prefix: string, kind: 'tx' | 'session', secure: boolean): string {
  const base = `${prefix}${kind}`;
  return secure ? `__Host-${base}` : base;
}

export function shouldUseSecureCookies(requestUrl: string): boolean {
  try {
    const url = new URL(requestUrl);
    if (url.protocol === 'https:') {
      return true;
    }
  } catch {
    // Fall through to environment default.
  }
  return process.env.NODE_ENV === 'production';
}

export function chunkCookieValue(
  name: string,
  value: string,
): Array<{ name: string; value: string }> {
  if (value.length <= MAX_COOKIE_CHUNK_LENGTH) {
    return [{ name, value }];
  }
  const chunks: Array<{ name: string; value: string }> = [];
  const count = Math.ceil(value.length / MAX_COOKIE_CHUNK_LENGTH);
  chunks.push({ name: `${name}.n`, value: String(count) });
  for (let index = 0; index < count; index += 1) {
    chunks.push({
      name: `${name}.${index}`,
      value: value.slice(index * MAX_COOKIE_CHUNK_LENGTH, (index + 1) * MAX_COOKIE_CHUNK_LENGTH),
    });
  }
  return chunks;
}

export function readChunkedCookie(cookies: Map<string, string>, name: string): string | undefined {
  const direct = cookies.get(name);
  if (direct !== undefined && direct !== '') {
    return direct;
  }
  const countRaw = cookies.get(`${name}.n`);
  if (countRaw === undefined) {
    return undefined;
  }
  const count = Number(countRaw);
  if (!Number.isInteger(count) || count < 1 || count > 20) {
    return undefined;
  }
  let assembled = '';
  for (let index = 0; index < count; index += 1) {
    const chunk = cookies.get(`${name}.${index}`);
    if (chunk === undefined) {
      return undefined;
    }
    assembled += chunk;
  }
  return assembled;
}

export function clearCookieNames(name: string, cookies: Map<string, string>): string[] {
  const names = [name, `${name}.n`];
  const countRaw = cookies.get(`${name}.n`);
  const count = countRaw === undefined ? 0 : Number(countRaw);
  if (Number.isInteger(count) && count > 0 && count <= 20) {
    for (let index = 0; index < count; index += 1) {
      names.push(`${name}.${index}`);
    }
  }
  return names;
}

export function expiredCookie(name: string, secure: boolean): CookieRecord {
  return {
    name,
    value: '',
    options: {
      httpOnly: true,
      secure,
      sameSite: 'lax',
      path: '/',
      maxAge: 0,
    },
  };
}

export function sessionCookieOptions(secure: boolean, maxAge: number): CookieSerializeOptions {
  return {
    httpOnly: true,
    secure,
    sameSite: 'lax',
    path: '/',
    maxAge,
  };
}
