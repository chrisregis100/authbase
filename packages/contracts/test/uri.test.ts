import { describe, expect, it } from 'vitest';

import {
  CreateClientRequestSchema,
  findRedirectUriViolation,
  HttpsUrlSchema,
  isHttpsUrl,
  isRegisteredRedirectUri,
  isValidRedirectUri,
  RedirectUriSchema,
  toValidationErrorDetails,
  UpdateClientRequestSchema,
  UpdateProfileRequestSchema,
  URI_MAX_LENGTH,
  validationErrorCode,
} from '../src/index.js';
import { validInputs } from './fixtures.js';

const REJECTED = [
  ['https://*.example.com/callback', 'wildcard'],
  ['https://app.example.com/*', 'wildcard'],
  ['https://app.example.com/callback?next=*', 'wildcard'],
  ['https://app.example.com/callback#token', 'fragment'],
  ['https://app.example.com/callback#', 'fragment'],
  ['javascript:alert(1)', 'forbidden_scheme'],
  ['JavaScript:alert(1)', 'forbidden_scheme'],
  ['javascript://app.example.com/%0Aalert(1)', 'forbidden_scheme'],
  ['data:text/html,<script>alert(1)</script>', 'forbidden_scheme'],
  ['data:text/html;base64,PHNjcmlwdD4=', 'forbidden_scheme'],
  ['file:///etc/passwd', 'forbidden_scheme'],
  ['vbscript:msgbox(1)', 'forbidden_scheme'],
  ['ftp://app.example.com/callback', 'forbidden_scheme'],
  ['com.example.app:/callback', 'forbidden_scheme'],
  ['/callback', 'not_absolute'],
  ['callback', 'not_absolute'],
  ['//app.example.com/callback', 'not_absolute'],
  ['app.example.com/callback', 'not_absolute'],
  ['', 'not_absolute'],
  ['http://app.example.com/callback', 'insecure_scheme'],
  ['http://localhost.example.com/callback', 'insecure_scheme'],
  ['http://127.0.0.1.example.com/callback', 'insecure_scheme'],
  ['http://192.168.1.10/callback', 'insecure_scheme'],
  ['http://[::1]/callback', 'insecure_scheme'],
  ['https://user:pass@app.example.com/callback', 'credentials'],
  ['https://app.example.com@evil.example/callback', 'credentials'],
  ['https:app.example.com/callback', 'malformed'],
  ['https:/app.example.com/callback', 'malformed'],
  ['https://', 'malformed'],
  ['https://app.example.com/call back', 'malformed'],
  [' https://app.example.com/callback', 'malformed'],
  ['https://app.example.com/callback\n', 'malformed'],
  ['https://app.example.com\\@evil.example/callback', 'malformed'],
  ['\tjavascript:alert(1)', 'malformed'],
  [`https://app.example.com/${'a'.repeat(URI_MAX_LENGTH)}`, 'too_long'],
] as const;

const ACCEPTED = [
  'https://app.example.com/callback',
  'https://app.example.com:8443/callback',
  'https://app.example.com/callback?tenant=1',
  'https://app.example.com',
  'HTTPS://app.example.com/callback',
];

const LOOPBACK = [
  'http://localhost:3001/callback',
  'http://localhost/callback',
  'http://127.0.0.1:3001/callback',
];

describe('redirect URI validation (SEC-08)', () => {
  it.each(REJECTED)('rejects %j as %s', (uri, violation) => {
    expect(findRedirectUriViolation(uri)).toBe(violation);
    expect(isValidRedirectUri(uri)).toBe(false);
  });

  it.each(REJECTED.filter(([, violation]) => violation !== 'insecure_scheme'))(
    'still rejects %j when the loopback exception is enabled',
    (uri, violation) => {
      expect(findRedirectUriViolation(uri, { allowInsecureLoopback: true })).toBe(violation);
      expect(RedirectUriSchema.safeParse(uri).success).toBe(false);
    },
  );

  it.each(ACCEPTED)('accepts %j', (uri) => {
    expect(findRedirectUriViolation(uri)).toBeNull();
    expect(RedirectUriSchema.parse(uri)).toBe(uri);
  });

  it.each(LOOPBACK)('accepts %j outside production only', (uri) => {
    expect(findRedirectUriViolation(uri)).toBe('insecure_scheme');
    expect(findRedirectUriViolation(uri, { allowInsecureLoopback: false })).toBe('insecure_scheme');
    expect(findRedirectUriViolation(uri, { allowInsecureLoopback: true })).toBeNull();
  });

  it.each([
    'http://app.example.com/callback',
    'http://localhost.example.com/callback',
    'http://192.168.1.10/callback',
    'http://[::1]/callback',
    'http://0.0.0.0/callback',
  ])('never extends the loopback exception to %j', (uri) => {
    expect(findRedirectUriViolation(uri, { allowInsecureLoopback: true })).toBe('insecure_scheme');
    expect(RedirectUriSchema.safeParse(uri).success).toBe(false);
  });

  it('rejects a non-string value', () => {
    expect(RedirectUriSchema.safeParse(['https://app.example.com']).success).toBe(false);
    expect(RedirectUriSchema.safeParse(null).success).toBe(false);
  });

  it('does not normalize the URI it accepts', () => {
    const uri = 'HTTPS://App.Example.com:443/Callback/../x?a=1';
    expect(RedirectUriSchema.parse(uri)).toBe(uri);
  });
});

describe('redirect URI whitelist matching (SEC-08)', () => {
  const registered = ['https://app.example.com/callback'];

  it('matches the registered URI only', () => {
    expect(isRegisteredRedirectUri(registered, 'https://app.example.com/callback')).toBe(true);
  });

  it.each([
    'https://app.example.com/callback/',
    'https://app.example.com/callback?x=1',
    'https://app.example.com/Callback',
    'https://APP.example.com/callback',
    'https://app.example.com:443/callback',
    'https://app.example.com/callback/../callback',
    'https://app.example.com/callback%2F',
    'https://sub.app.example.com/callback',
    'https://app.example.com.evil.example/callback',
    'http://app.example.com/callback',
    'https://app.example.com/callbac',
    '',
  ])('does not match the variation %j', (candidate) => {
    expect(isRegisteredRedirectUri(registered, candidate)).toBe(false);
  });

  it('matches nothing against an empty whitelist', () => {
    expect(isRegisteredRedirectUri([], 'https://app.example.com/callback')).toBe(false);
  });
});

describe('redirect URIs in client payloads', () => {
  const client = validInputs.createClient.body;

  function parseClient(overrides: Record<string, unknown>) {
    return CreateClientRequestSchema.safeParse({ ...client, ...overrides });
  }

  it.each(['redirectUris', 'postLogoutRedirectUris'])(
    'maps a rejected %s entry to INVALID_REDIRECT_URI',
    (field) => {
      for (const [uri] of REJECTED.filter(([, violation]) => violation !== 'insecure_scheme')) {
        const result = parseClient({ [field]: ['https://app1.example.com/callback', uri] });
        expect(result.success, uri).toBe(false);
        const issues = result.error?.issues ?? [];
        expect(validationErrorCode(issues), uri).toBe('INVALID_REDIRECT_URI');
        expect(Object.keys(toValidationErrorDetails(issues).fieldErrors)).toEqual([`${field}.1`]);
      }
    },
  );

  it('maps a rejected backchannelLogoutUri to INVALID_REDIRECT_URI', () => {
    const result = parseClient({ backchannelLogoutUri: 'javascript:alert(1)' });
    expect(validationErrorCode(result.error?.issues ?? [])).toBe('INVALID_REDIRECT_URI');
    const update = UpdateClientRequestSchema.safeParse({ redirectUris: ['https://*.example.com'] });
    expect(validationErrorCode(update.error?.issues ?? [])).toBe('INVALID_REDIRECT_URI');
  });

  it('answers VALIDATION_ERROR as soon as another rule is broken', () => {
    const mixed = parseClient({ name: '', redirectUris: ['javascript:alert(1)'] });
    expect(validationErrorCode(mixed.error?.issues ?? [])).toBe('VALIDATION_ERROR');
    const unknown = parseClient({ redirectUris: ['javascript:alert(1)'], extra: true });
    expect(validationErrorCode(unknown.error?.issues ?? [])).toBe('VALIDATION_ERROR');
    const none = parseClient({ redirectUris: [] });
    expect(validationErrorCode(none.error?.issues ?? [])).toBe('VALIDATION_ERROR');
    expect(validationErrorCode([])).toBe('VALIDATION_ERROR');
  });

  it('requires at least one redirect URI and no duplicate', () => {
    expect(parseClient({ redirectUris: [] }).success).toBe(false);
    const duplicated = ['https://app1.example.com/callback', 'https://app1.example.com/callback'];
    expect(parseClient({ redirectUris: duplicated }).success).toBe(false);
    expect(UpdateClientRequestSchema.safeParse({ redirectUris: [] }).success).toBe(false);
  });

  it('accepts loopback http at schema level, which production must refuse on top', () => {
    const result = parseClient({ redirectUris: ['http://localhost:3001/callback'] });
    expect(result.success).toBe(true);
    expect(findRedirectUriViolation('http://localhost:3001/callback')).toBe('insecure_scheme');
  });
});

describe('https URL validation (avatarUrl, logoUrl)', () => {
  it.each([
    'javascript:alert(1)',
    'data:image/png;base64,AAAA',
    'http://cdn.example.com/a.png',
    'http://localhost/a.png',
    '//cdn.example.com/a.png',
    '/a.png',
    'https://',
    'https://user:pass@cdn.example.com/a.png',
    ' https://cdn.example.com/a.png',
    'HTTPS://cdn.example.com/a.png',
    `https://cdn.example.com/${'a'.repeat(512)}`,
  ])('rejects %j', (url) => {
    expect(HttpsUrlSchema.safeParse(url).success).toBe(false);
    expect(UpdateProfileRequestSchema.safeParse({ avatarUrl: url }).success).toBe(false);
    expect(
      CreateClientRequestSchema.safeParse({ ...validInputs.createClient.body, logoUrl: url })
        .success,
    ).toBe(false);
  });

  it('accepts an https URL of at most 512 characters, and null', () => {
    const longest = `https://cdn.example.com/${'a'.repeat(512 - 24)}`;
    expect(longest.length).toBe(512);
    expect(isHttpsUrl(longest)).toBe(true);
    expect(HttpsUrlSchema.safeParse(longest).success).toBe(true);
    expect(UpdateProfileRequestSchema.parse({ avatarUrl: null })).toEqual({ avatarUrl: null });
  });

  it('reports an invalid avatar as VALIDATION_ERROR, not INVALID_REDIRECT_URI', () => {
    const result = UpdateProfileRequestSchema.safeParse({ avatarUrl: 'javascript:alert(1)' });
    expect(validationErrorCode(result.error?.issues ?? [])).toBe('VALIDATION_ERROR');
  });
});
