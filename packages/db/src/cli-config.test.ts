import { describe, expect, it } from 'vitest';

import { LOCAL_DEV_DATABASE_URL, resolveCliConfig } from './cli-config.js';

const REMOTE_URL = 'postgres://app:s3cret-value@db.internal.example:6543/authbase?sslmode=require';

describe('resolveCliConfig', () => {
  it('targets the local stack when DATABASE_URL is not set outside production', () => {
    expect(resolveCliConfig(['migrate'], {})).toEqual({
      ok: true,
      config: {
        command: 'migrate',
        url: LOCAL_DEV_DATABASE_URL,
        target: 'localhost:5432/authbase',
      },
    });
  });

  it('uses DATABASE_URL and describes the target without credentials', () => {
    const result = resolveCliConfig(['migrate'], {
      DATABASE_URL: REMOTE_URL,
      NODE_ENV: 'production',
    });

    expect(result).toEqual({
      ok: true,
      config: { command: 'migrate', url: REMOTE_URL, target: 'db.internal.example:6543/authbase' },
    });
  });

  it('requires DATABASE_URL in production', () => {
    expect(resolveCliConfig(['migrate'], { NODE_ENV: 'production' })).toEqual({
      ok: false,
      message: 'DATABASE_URL is required when NODE_ENV is production.',
    });
  });

  it('never resets in production', () => {
    const result = resolveCliConfig(['reset', '--allow-remote'], {
      DATABASE_URL: LOCAL_DEV_DATABASE_URL,
      NODE_ENV: 'production',
    });

    expect(result).toEqual({
      ok: false,
      message: 'reset is disabled when NODE_ENV is production.',
    });
  });

  it('refuses to reset a database on another machine unless confirmed', () => {
    const refused = resolveCliConfig(['reset'], { DATABASE_URL: REMOTE_URL });
    const confirmed = resolveCliConfig(['reset', '--allow-remote'], { DATABASE_URL: REMOTE_URL });

    expect(refused.ok).toBe(false);
    expect(confirmed.ok).toBe(true);
  });

  it.each(['localhost', '127.0.0.1', '[::1]'])('resets a database on %s', (host) => {
    const result = resolveCliConfig(['reset'], {
      DATABASE_URL: `postgres://authbase:pw@${host}:5432/authbase`,
    });

    expect(result.ok).toBe(true);
  });

  it.each([
    [[], 'Usage'],
    [['seed'], 'Usage'],
    [['migrate', '--force'], 'Unknown option: --force'],
  ])('refuses the arguments %j', (args, message) => {
    const result = resolveCliConfig(args, {});

    expect(result.ok).toBe(false);
    expect(JSON.stringify(result)).toContain(message);
  });

  it.each(['not a url', 'mysql://user:s3cret-value@localhost/authbase'])(
    'refuses the invalid DATABASE_URL "%s" without echoing it',
    (url) => {
      const result = resolveCliConfig(['migrate'], { DATABASE_URL: url });

      expect(result.ok).toBe(false);
      expect(JSON.stringify(result)).not.toContain('s3cret-value');
      expect(JSON.stringify(result)).not.toContain(url);
    },
  );

  it('never includes the password in a refusal message', () => {
    const result = resolveCliConfig(['reset'], { DATABASE_URL: REMOTE_URL });

    expect(JSON.stringify(result)).not.toContain('s3cret-value');
  });
});
