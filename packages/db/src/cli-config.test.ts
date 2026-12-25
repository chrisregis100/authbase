import { mkdtemp, rm } from 'node:fs/promises';
import { createServer } from 'node:net';
import type { ListenOptions, Server } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { LOCAL_DEV_DATABASE_URL, resolveCliConfig } from './cli-config.js';
import type { CliConfig, CliConfigResult } from './cli-config.js';

const SECRET = 's3cret-value';
const REMOTE_HOST = 'db.prod.example.com';
const REMOTE_URL = `postgres://app:${SECRET}@${REMOTE_HOST}:6543/authbase?sslmode=verify-full`;
const LOCAL_URL = `postgres://authbase:${SECRET}@localhost:5432/authbase`;

// node-postgres falls back on these when the URL leaves the matching part out.
const DRIVER_ENVIRONMENT = ['PGHOST', 'PGPORT', 'PGDATABASE', 'PGUSER', 'PGPASSWORD', 'PGOPTIONS'];

function resolve(
  command: 'migrate' | 'reset' | 'seed',
  url: string,
  ...flags: string[]
): CliConfigResult {
  return resolveCliConfig([command, ...flags], { DATABASE_URL: url });
}

function accepted(result: CliConfigResult): CliConfig {
  if (!result.ok) {
    throw new Error(`Expected the CLI to accept, but it refused: ${result.message}`);
  }
  return result.config;
}

function refusal(result: CliConfigResult): string {
  if (result.ok) {
    throw new Error(`Expected the CLI to refuse, but it targets ${result.config.target}`);
  }
  return result.message;
}

/** What node-postgres will dial, read from the client the CLI is about to connect. */
function dialled(config: CliConfig): { host: string; port: number; database: string | undefined } {
  const { host, port, database } = config.client;
  return { host, port, database };
}

beforeEach(() => {
  for (const name of DRIVER_ENVIRONMENT) {
    vi.stubEnv(name, undefined);
  }
});

afterEach(() => {
  vi.unstubAllEnvs();
});

describe('resolveCliConfig', () => {
  it('targets the local stack when DATABASE_URL is not set outside production', () => {
    const config = accepted(resolveCliConfig(['migrate'], {}));

    expect(config.command).toBe('migrate');
    expect(config.target).toBe('localhost:5432/authbase');
    expect(dialled(config)).toEqual({ host: 'localhost', port: 5432, database: 'authbase' });
  });

  it('resets the local stack when DATABASE_URL is not set outside production', () => {
    const config = accepted(resolveCliConfig(['reset'], {}));

    expect(config.target).toBe('localhost:5432/authbase');
  });

  it('uses DATABASE_URL and describes the target without credentials', () => {
    const config = accepted(
      resolveCliConfig(['migrate'], { DATABASE_URL: REMOTE_URL, NODE_ENV: 'production' }),
    );

    expect(config.target).toBe(`${REMOTE_HOST}:6543/authbase`);
    expect(dialled(config)).toEqual({ host: REMOTE_HOST, port: 6543, database: 'authbase' });
  });

  it('requires DATABASE_URL in production', () => {
    expect(resolveCliConfig(['migrate'], { NODE_ENV: 'production' })).toEqual({
      ok: false,
      message: 'DATABASE_URL is required when NODE_ENV is production.',
    });
  });

  it.each([LOCAL_DEV_DATABASE_URL, REMOTE_URL, undefined])(
    'never resets in production, even when confirmed (DATABASE_URL: %s)',
    (url) => {
      const result = resolveCliConfig(['reset', '--allow-remote'], {
        DATABASE_URL: url,
        NODE_ENV: 'production',
      });

      expect(refusal(result)).toMatch(/production/);
    },
  );

  it.each(['Production', 'prod', 'staging'])(
    'refuses reset when NODE_ENV is %s, with the production message',
    (nodeEnv) => {
      const result = resolveCliConfig(['reset', '--allow-remote'], {
        DATABASE_URL: LOCAL_URL,
        NODE_ENV: nodeEnv,
      });

      expect(refusal(result)).toBe('reset is disabled when NODE_ENV is production.');
    },
  );

  it.each([LOCAL_DEV_DATABASE_URL, REMOTE_URL, undefined])(
    'never seeds in production (DATABASE_URL: %s)',
    (url) => {
      const result = resolveCliConfig(['seed'], {
        DATABASE_URL: url,
        NODE_ENV: 'production',
      });

      expect(refusal(result)).toMatch(/production/);
    },
  );

  it.each(['Production', 'prod', 'staging'])(
    'refuses seed when NODE_ENV is %s, with the production message',
    (nodeEnv) => {
      const result = resolveCliConfig(['seed'], {
        DATABASE_URL: LOCAL_URL,
        NODE_ENV: nodeEnv,
      });

      expect(refusal(result)).toBe('seed is disabled when NODE_ENV is production.');
    },
  );

  it.each([undefined, 'development', 'test'] as const)(
    'allows reset when NODE_ENV is %s',
    (nodeEnv) => {
      const env =
        nodeEnv === undefined
          ? { DATABASE_URL: LOCAL_URL }
          : { DATABASE_URL: LOCAL_URL, NODE_ENV: nodeEnv };

      expect(accepted(resolveCliConfig(['reset'], env)).target).toBe('localhost:5432/authbase');
    },
  );

  it.each([undefined, 'development', 'test'] as const)(
    'allows seed when NODE_ENV is %s',
    (nodeEnv) => {
      const env =
        nodeEnv === undefined
          ? { DATABASE_URL: LOCAL_URL }
          : { DATABASE_URL: LOCAL_URL, NODE_ENV: nodeEnv };

      expect(accepted(resolveCliConfig(['seed'], env)).target).toBe('localhost:5432/authbase');
    },
  );

  it('seeds the local stack when DATABASE_URL is not set outside production', () => {
    const config = accepted(resolveCliConfig(['seed'], {}));

    expect(config.command).toBe('seed');
    expect(config.target).toBe('localhost:5432/authbase');
  });

  it.each([
    [[], 'Usage'],
    [['drop'], 'Usage'],
    [['migrate', '--force'], 'Unknown option: --force'],
  ])('refuses the arguments %j', (args, message) => {
    expect(refusal(resolveCliConfig(args, {}))).toContain(message);
  });

  it.each([
    'not a url',
    `mysql://user:${SECRET}@localhost/authbase`,
    `authbase-${SECRET}`,
    ` postgres://authbase:${SECRET}@localhost:5432/authbase`,
    `POSTGRES://authbase:${SECRET}@localhost:5432/authbase`,
    `socket://authbase:${SECRET}@/var/run/postgresql?db=authbase`,
    '/var/run/postgresql authbase',
    `postgres://authbase:${SECRET}@:5432/authbase`,
    `postgres://authbase:${SECRET}@::1:5432/authbase`,
    `postgres://authbase:${SECRET}@localhost:notaport/authbase`,
    `postgres://authbase:${SECRET}@localhost:5432/authbase?sslrootcert=/nonexistent/${SECRET}.pem`,
    `postgres://authbase:4711/${SECRET}@localhost:5432/resetprobe`,
    `postgres://authbase:/${SECRET}@localhost:5432/resetprobe`,
    `postgres://authbase:4711?${SECRET}@localhost:5432/resetprobe`,
    `postgres://authbase:4711#${SECRET}@localhost:5432/resetprobe`,
    `postgres://authbase:ab/${SECRET}@localhost:5432/resetprobe`,
    `postgresql://authbase:4711/${SECRET}@db.example.test/resetprobe?sslmode=require`,
    `postgres://authbase:p@ss/${SECRET}@localhost:5432/authbase`,
    `postgres://authbase:p@ss?${SECRET}@localhost:5432/authbase`,
    `postgres://authbase:p@ss#${SECRET}@localhost:5432/authbase`,
    `postgres://authbase:p@ss?word@localhost:5432`,
    `postgres://authbase:p@ss#word@localhost:5432`,
    `postgres://authbase:4711/${SECRET}@/var/run/postgresql`,
    `postgres://authbase:4711/${SECRET}@localhost`,
    `postgres://authbase:4711/${SECRET}@dbhost:5432/authbase`,
    `postgres://authbase:4711/${SECRET}@db-host:5432/authbase`,
    `postgres://authbase:4711?${SECRET}@dbhost:5432/authbase`,
    `postgres://authbase:4711#${SECRET}@dbhost:5432/authbase`,
    `postgres://authbase:4711?${SECRET}@db-host:5432/authbase`,
    `postgres://authbase:4711#${SECRET}@db-host:5432/authbase`,
    `postgres://authbase:4711/${SECRET}@authbase:5432/db`,
    `postgres://localhost:4711/${SECRET}@localhost:5432/db`,
    `postgres://authbase:4711?${SECRET}=x@localhost:5432/authbase`,
    `postgres://authbase:4711#${SECRET}=x@localhost:5432/authbase`,
    `postgres://authbase:4711/${SECRET}@dbhost/authbase`,
    `postgres://authbase:4711/${SECRET}@db-host/authbase`,
    `postgres://authbase:4711?${SECRET}@dbhost/authbase`,
    `postgres://authbase:4711#${SECRET}@dbhost/authbase`,
    `postgres://authbase:4711?${SECRET}@db-host/authbase`,
    `postgres://authbase:4711#${SECRET}@db-host/authbase`,
  ])('refuses the invalid DATABASE_URL "%s" without echoing it', (url) => {
    for (const command of ['migrate', 'reset', 'seed'] as const) {
      const message = refusal(resolve(command, url, '--allow-remote'));

      expect(message).not.toContain(SECRET);
      expect(message).not.toContain(url);
    }
  });

  it.each([
    `postgres://authbase:4711/${SECRET}@localhost:5432/resetprobe`,
    `postgres://authbase:/${SECRET}@localhost:5432/resetprobe`,
    `postgres://authbase:4711?${SECRET}@localhost:5432/resetprobe`,
    `postgres://authbase:4711#${SECRET}@localhost:5432/resetprobe`,
    `postgresql://authbase:4711/${SECRET}@db.example.test/resetprobe?sslmode=require`,
    `postgres://authbase:p@ss/${SECRET}@localhost:5432/authbase`,
    `postgres://authbase:p@ss?${SECRET}@localhost:5432/authbase`,
    `postgres://authbase:p@ss#${SECRET}@localhost:5432/authbase`,
    `postgres://authbase:p@ss?word@localhost:5432`,
    `postgres://authbase:p@ss#word@localhost:5432`,
    `postgres://authbase:4711/${SECRET}@/var/run/postgresql`,
    `postgres://authbase:4711/${SECRET}@localhost`,
    `postgres://authbase:4711/${SECRET}@localhost:5432`,
    `postgres://u:p@ss/word@localhost/db`,
    `postgres://authbase:p@ss?word@/var/run/postgresql`,
    `postgres://authbase:4711/${SECRET}@dbhost:5432/authbase`,
    `postgres://authbase:4711/${SECRET}@db-host:5432/authbase`,
    `postgres://authbase:4711?${SECRET}@dbhost:5432/authbase`,
    `postgres://authbase:4711#${SECRET}@dbhost:5432/authbase`,
    `postgres://authbase:4711?${SECRET}@db-host:5432/authbase`,
    `postgres://authbase:4711#${SECRET}@db-host:5432/authbase`,
    `postgres://authbase:4711/${SECRET}@authbase:5432/db`,
    `postgres://localhost:4711/${SECRET}@localhost:5432/db`,
    `postgres://authbase:4711?${SECRET}=x@localhost:5432/authbase`,
    `postgres://authbase:4711#${SECRET}=x@localhost:5432/authbase`,
    `postgres://authbase:p@ss/${SECRET}@dbhost:5432/authbase`,
    `postgres://authbase:4711/${SECRET}@dbhost/authbase`,
    `postgres://authbase:4711/${SECRET}@db-host/authbase`,
    `postgres://authbase:4711?${SECRET}@dbhost/authbase`,
    `postgres://authbase:4711#${SECRET}@dbhost/authbase`,
    `postgres://authbase:4711?${SECRET}@db-host/authbase`,
    `postgres://authbase:4711#${SECRET}@db-host/authbase`,
  ])('refuses "%s" when an "@" follows the authority, without echoing the password', (url) => {
    for (const command of ['migrate', 'reset', 'seed'] as const) {
      const message = refusal(resolve(command, url, '--allow-remote'));

      expect(message).toBe(
        'DATABASE_URL has an "@" after the end of its host: percent-encode "/", "?", "#" and "@" in the user name and the password.',
      );
      expect(message).not.toContain(SECRET);
      expect(message).not.toContain(url);
      expect(message).not.toContain('4711');
      expect(message).not.toContain('p@ss');
    }
  });

  it.each([
    {
      url: 'postgres://authbase:authbase_dev_password@localhost:5432/authbase',
      target: 'localhost:5432/authbase',
    },
    {
      url: 'postgres://authbase:p%2Fa%3Fs%23s%40word@localhost:5432/authbase',
      target: 'localhost:5432/authbase',
    },
    {
      url: 'postgres://authbase:p@ss@localhost:5432/authbase',
      target: 'localhost:5432/authbase',
    },
    {
      url: 'postgres://authbase:pw@localhost:5432/authbase?sslmode=require&application_name=probe',
      target: 'localhost:5432/authbase',
    },
    {
      url: 'postgres://authbase:pw@localhost:5432/auth@base',
      target: 'localhost:5432/auth@base',
    },
    {
      url: 'postgres://authbase:pw@localhost:5432/db@name',
      target: 'localhost:5432/db@name',
    },
    {
      url: 'postgres://authbase:pw@localhost:5432/db@name/extra',
      target: 'localhost:5432/db@name/extra',
    },
    {
      url: 'postgres://authbase:pw@localhost:5432/authbase?application_name=user@example.com',
      target: 'localhost:5432/authbase',
    },
    {
      url: 'postgres://authbase:pw@localhost:5432/authbase?redirect=@host/x',
      target: 'localhost:5432/authbase',
    },
    {
      url: 'postgres://authbase:pw@[::1]:5432/authbase',
      target: '[::1]:5432/authbase',
    },
    {
      url: 'postgres:///authbase?host=/var/run/postgresql',
      target: 'Unix socket /var/run/postgresql/.s.PGSQL.5432, database authbase',
    },
    {
      url: 'postgresql://localhost/authbase',
      target: 'localhost:5432/authbase',
    },
    {
      url: `postgres://authbase:${SECRET}@%2Fvar%2Frun%2Fpostgresql/authbase`,
      target: 'Unix socket /var/run/postgresql/.s.PGSQL.5432, database authbase',
    },
    {
      url: `postgres://authbase:${SECRET}@localhost:5432/authbase?host=/var/run/postgresql`,
      target: 'Unix socket /var/run/postgresql/.s.PGSQL.5432, database authbase',
    },
    {
      url: `postgres://authbase:${SECRET}@/authbase`,
      target: 'localhost:5432/authbase',
    },
    {
      url: `postgres://authbase:${SECRET}@localhost/authbase`,
      target: 'localhost:5432/authbase',
    },
    {
      url: `postgres://authbase:${SECRET}@localhost:5432`,
      target: 'localhost:5432/authbase',
    },
    {
      url: `postgres://authbase:${SECRET}@${REMOTE_HOST}:6543/authbase`,
      target: `${REMOTE_HOST}:6543/authbase`,
    },
    {
      url: `postgres://authbase:${SECRET}@localhost:5432/authbase?host=${REMOTE_HOST}`,
      target: `${REMOTE_HOST}:5432/authbase`,
    },
    {
      url: `postgres://authbase:${SECRET}@[2001:db8::1]:5432/authbase`,
      target: '[2001:db8::1]:5432/authbase',
    },
    {
      url: `postgres://authbase:${SECRET}@dbhost:5432/authbase`,
      target: 'dbhost:5432/authbase',
    },
    {
      url: `postgres://authbase:${SECRET}@db-host:5432/authbase`,
      target: 'db-host:5432/authbase',
    },
    {
      url: `postgres://authbase:${SECRET}@dbhost/authbase`,
      target: 'dbhost:5432/authbase',
    },
    {
      url: 'postgres://localhost:5432/db@name',
      target: 'localhost:5432/db@name',
    },
  ])('still accepts the legitimate URL $url', ({ url, target }) => {
    const config = accepted(resolve('migrate', url));

    expect(config.target).toBe(target);
    expect(config.target).not.toContain(SECRET);
    expect(config.target).not.toContain(url);
  });
});

describe('the target is the server node-postgres connects to, not the one the URL seems to name', () => {
  it.each([
    {
      case: 'a host parameter replaces the host',
      url: `${LOCAL_URL}?host=${REMOTE_HOST}`,
      target: `${REMOTE_HOST}:5432/authbase`,
      dials: { host: REMOTE_HOST, port: 5432, database: 'authbase' },
    },
    {
      case: 'host and port parameters replace the whole authority',
      url: `${LOCAL_URL}?host=${REMOTE_HOST}&port=6543`,
      target: `${REMOTE_HOST}:6543/authbase`,
      dials: { host: REMOTE_HOST, port: 6543, database: 'authbase' },
    },
    {
      case: 'a port parameter replaces the port',
      url: `${LOCAL_URL}?port=6543`,
      target: 'localhost:6543/authbase',
      dials: { host: 'localhost', port: 6543, database: 'authbase' },
    },
    {
      case: 'the last of several host parameters wins',
      url: `${LOCAL_URL}?host=localhost&host=${REMOTE_HOST}`,
      target: `${REMOTE_HOST}:5432/authbase`,
      dials: { host: REMOTE_HOST, port: 5432, database: 'authbase' },
    },
    {
      case: 'a host parameter turns the connection into a Unix socket',
      url: `${LOCAL_URL}?host=/var/run/postgresql`,
      target: 'Unix socket /var/run/postgresql/.s.PGSQL.5432, database authbase',
      dials: { host: '/var/run/postgresql', port: 5432, database: 'authbase' },
    },
    {
      case: 'a percent-encoded host is decoded',
      url: `postgres://authbase:${SECRET}@db%2Eprod%2Eexample%2Ecom:5432/authbase`,
      target: `${REMOTE_HOST}:5432/authbase`,
      dials: { host: REMOTE_HOST, port: 5432, database: 'authbase' },
    },
    {
      case: 'a percent-encoded host can be a Unix socket directory',
      url: `postgres://authbase:${SECRET}@%2Fvar%2Frun%2Fpostgresql/authbase`,
      target: 'Unix socket /var/run/postgresql/.s.PGSQL.5432, database authbase',
      dials: { host: '/var/run/postgresql', port: 5432, database: 'authbase' },
    },
    {
      case: 'an IPv6 address is printed between brackets',
      url: `postgres://authbase:${SECRET}@[::1]:5432/authbase`,
      target: '[::1]:5432/authbase',
      dials: { host: '::1', port: 5432, database: 'authbase' },
    },
    {
      case: 'hostaddr, database and dbname parameters do not move the target',
      url: `${LOCAL_URL}?hostaddr=203.0.113.9&database=other&dbname=other`,
      target: 'localhost:5432/authbase',
      dials: { host: 'localhost', port: 5432, database: 'authbase' },
    },
    {
      case: 'a connectionString parameter is not parsed again',
      url: `${LOCAL_URL}?connectionString=${encodeURIComponent(REMOTE_URL)}`,
      target: 'localhost:5432/authbase',
      dials: { host: 'localhost', port: 5432, database: 'authbase' },
    },
    {
      case: 'user, password and options parameters do not move the target',
      url: `${LOCAL_URL}?user=other&password=other&options=-c%20search_path%3Dother`,
      target: 'localhost:5432/authbase',
      dials: { host: 'localhost', port: 5432, database: 'authbase' },
    },
    {
      case: 'a fragment is not a parameter',
      url: `${LOCAL_URL}#?host=${REMOTE_HOST}`,
      target: 'localhost:5432/authbase',
      dials: { host: 'localhost', port: 5432, database: 'authbase' },
    },
    {
      case: 'the database defaults to the user name',
      url: `postgres://authbase:${SECRET}@localhost:5432`,
      target: 'localhost:5432/authbase',
      dials: { host: 'localhost', port: 5432, database: 'authbase' },
    },
    {
      case: 'an empty host means localhost',
      url: `postgres://authbase:${SECRET}@/authbase`,
      target: 'localhost:5432/authbase',
      dials: { host: 'localhost', port: 5432, database: 'authbase' },
    },
  ])('$case', ({ url, target, dials }) => {
    for (const command of ['migrate', 'reset', 'seed'] as const) {
      const config = accepted(resolve(command, url, '--allow-remote'));

      expect(config.target).toBe(target);
      expect(dialled(config)).toEqual(dials);
      expect(config.target).not.toContain(SECRET);
    }
  });
});

describe('PG* environment variables', () => {
  it('are ignored for what the URL states', () => {
    vi.stubEnv('PGHOST', REMOTE_HOST);
    vi.stubEnv('PGPORT', '6543');
    vi.stubEnv('PGDATABASE', 'other');
    vi.stubEnv('PGHOSTADDR', '203.0.113.9');

    const config = accepted(resolve('reset', LOCAL_URL));

    expect(config.target).toBe('localhost:5432/authbase');
    expect(dialled(config)).toEqual({ host: 'localhost', port: 5432, database: 'authbase' });
  });

  it.each([`postgres:///authbase`, `postgres://authbase:${SECRET}@/authbase`])(
    'PGHOST supplies the host that "%s" omits: reset is refused, migrate shows it',
    (url) => {
      vi.stubEnv('PGHOST', REMOTE_HOST);

      expect(refusal(resolve('reset', url))).toContain(REMOTE_HOST);
      expect(accepted(resolve('migrate', url)).target).toBe(`${REMOTE_HOST}:5432/authbase`);
      expect(accepted(resolve('reset', url, '--allow-remote')).target).toBe(
        `${REMOTE_HOST}:5432/authbase`,
      );
    },
  );

  it('PGHOST can supply a Unix socket directory', () => {
    vi.stubEnv('PGHOST', '/var/run/postgresql');

    expect(accepted(resolve('reset', 'postgres:///authbase')).target).toBe(
      'Unix socket /var/run/postgresql/.s.PGSQL.5432, database authbase',
    );
  });

  it('PGPORT supplies the port that the URL omits, and the target shows it', () => {
    vi.stubEnv('PGPORT', '6543');

    for (const command of ['migrate', 'reset', 'seed'] as const) {
      const config = accepted(resolve(command, `postgres://authbase:${SECRET}@localhost/authbase`));

      expect(config.target).toBe('localhost:6543/authbase');
      expect(dialled(config).port).toBe(6543);
    }
  });

  it('PGDATABASE supplies the database that the URL omits, and the target shows it', () => {
    vi.stubEnv('PGDATABASE', 'other');

    for (const command of ['migrate', 'reset', 'seed'] as const) {
      const config = accepted(resolve(command, `postgres://authbase:${SECRET}@localhost:5432`));

      expect(config.target).toBe('localhost:5432/other');
      expect(dialled(config).database).toBe('other');
    }
  });

  it.each([
    {
      url: 'postgres://localhost:5432',
      database: 'db@name/extra',
      target: 'localhost:5432/db@name/extra',
    },
    {
      url: 'postgres://localhost:5432/',
      database: 'db@name/extra',
      target: 'localhost:5432/db@name/extra',
    },
    {
      url: 'postgres://localhost:5432',
      database: 'db@localhost',
      target: 'localhost:5432/db@localhost',
    },
    {
      url: 'postgres://localhost:5432',
      database: 'x@dbhost:5432',
      target: 'localhost:5432/x@dbhost:5432',
    },
    {
      url: `postgres://authbase:${SECRET}@localhost:5432`,
      database: 'x@dbhost:5432',
      target: 'localhost:5432/x@dbhost:5432',
    },
    {
      url: 'postgres://%2Fvar%2Frun%2Fpostgresql',
      database: 'db@name/extra',
      target: 'Unix socket /var/run/postgresql/.s.PGSQL.5432, database db@name/extra',
    },
  ])('keeps PGDATABASE $database when $url omits the database', ({ url, database, target }) => {
    vi.stubEnv('PGDATABASE', database);

    for (const command of ['migrate', 'reset', 'seed'] as const) {
      const config = accepted(resolve(command, url, '--allow-remote'));

      expect(config.target).toBe(target);
      expect(dialled(config).database).toBe(database);
      expect(config.target).not.toContain(SECRET);
    }
  });

  it('still refuses a leaked host written in the URL database path', () => {
    vi.stubEnv('PGDATABASE', 'other');
    const url = `postgres://authbase:4711/${SECRET}@dbhost/authbase`;

    for (const command of ['migrate', 'reset', 'seed'] as const) {
      const message = refusal(resolve(command, url, '--allow-remote'));

      expect(message).toBe(
        'DATABASE_URL has an "@" after the end of its host: percent-encode "/", "?", "#" and "@" in the user name and the password.',
      );
      expect(message).not.toContain(SECRET);
      expect(message).not.toContain(url);
    }
  });
});

describe('reset guard', () => {
  it.each([
    ['localhost', LOCAL_URL],
    ['127.0.0.1', `postgres://authbase:${SECRET}@127.0.0.1:5432/authbase`],
    ['[::1]', `postgres://authbase:${SECRET}@[::1]:5432/authbase`],
    ['a host parameter set to ::1', `${REMOTE_URL}&host=::1`],
    ['a host parameter set to localhost', `${REMOTE_URL}&host=localhost`],
    ['a percent-encoded localhost', `postgres://authbase:${SECRET}@%6c%6fcalhost:5432/authbase`],
    ['a Unix socket directory', `${LOCAL_URL}?host=/var/run/postgresql`],
    ['a percent-encoded socket', `postgres://authbase:${SECRET}@%2Ftmp/authbase`],
    ['a socket overriding a remote host', `${REMOTE_URL}&host=/var/run/postgresql`],
  ])('resets without confirmation on %s', (_, url) => {
    expect(resolve('reset', url).ok).toBe(true);
  });

  it.each([
    ['another machine', REMOTE_URL, REMOTE_HOST],
    ['a host parameter over localhost', `${LOCAL_URL}?host=${REMOTE_HOST}`, REMOTE_HOST],
    ['host and port parameters', `${LOCAL_URL}?host=${REMOTE_HOST}&port=6543`, REMOTE_HOST],
    [
      'a host parameter over 127.0.0.1',
      `postgres://a:${SECRET}@127.0.0.1/a?host=10.0.0.5`,
      '10.0.0.5',
    ],
    ['a host parameter over [::1]', `postgres://a:${SECRET}@[::1]/a?host=10.0.0.5`, '10.0.0.5'],
    ['a repeated host parameter', `${LOCAL_URL}?host=localhost&host=${REMOTE_HOST}`, REMOTE_HOST],
    ['a percent-encoded key', `${LOCAL_URL}?%68ost=${REMOTE_HOST}`, REMOTE_HOST],
    [
      // The malformed escape makes node-postgres re-encode the whole string, so
      // that it no longer reads h%6fst as a second, local, host parameter.
      'a later localhost host parameter that node-postgres does not read as one',
      `${LOCAL_URL}?host=${REMOTE_HOST}&h%6fst=localhost&x=%zz`,
      REMOTE_HOST,
    ],
    [
      'a percent-encoded remote host',
      `postgres://a:${SECRET}@db%2Eprod%2Eexample%2Ecom/a`,
      REMOTE_HOST,
    ],
    [
      'a host hidden behind user information',
      `postgres://localhost:5432@${REMOTE_HOST}/a`,
      REMOTE_HOST,
    ],
    ['a host list', `${LOCAL_URL}?host=localhost,${REMOTE_HOST}`, REMOTE_HOST],
    [
      'a host that only starts like localhost',
      `postgres://a:${SECRET}@localhost.${REMOTE_HOST}/a`,
      REMOTE_HOST,
    ],
    ['a single-label remote host', `postgres://authbase:${SECRET}@dbhost:5432/authbase`, 'dbhost'],
  ])('refuses to reset %s unless confirmed', (_, url, host) => {
    const message = refusal(resolve('reset', url));

    expect(message).toContain(host);
    expect(message).toContain('--allow-remote');
    expect(message).not.toContain(SECRET);
    expect(accepted(resolve('reset', url, '--allow-remote')).target).toContain(host);
  });

  // Fail closed: these may well reach this machine, but only the exact
  // spellings localhost, 127.0.0.1 and ::1 are taken as proof of it.
  it.each([
    'LOCALHOST',
    'Localhost',
    'localhost.',
    '127.0.0.2',
    '127.1',
    '2130706433',
    '0x7f.0.0.1',
    '0.0.0.0',
    '[::]',
    '[::ffff:127.0.0.1]',
    '[0:0:0:0:0:0:0:2]',
    'localhost.localdomain',
    'host.docker.internal',
  ])('refuses to reset on %s unless confirmed', (host) => {
    const url = `postgres://authbase:${SECRET}@${host}:5432/authbase`;

    expect(refusal(resolve('reset', url))).not.toContain(SECRET);
    expect(resolve('reset', url, '--allow-remote').ok).toBe(true);
  });

  it.each(['[::1]', '%3A%3A1%20', 'localhost%20', '%20localhost', 'localhost%00'])(
    'refuses to reset when the host parameter is "%s" unless confirmed',
    (host) => {
      expect(resolve('reset', `${LOCAL_URL}?host=${host}`).ok).toBe(false);
    },
  );
});

describe('the described target is the one node-postgres dials', () => {
  let server: Server;
  let connections: number;
  let socketDirectory: string | undefined;

  function listen(options: ListenOptions): Promise<void> {
    connections = 0;
    server = createServer((socket) => {
      connections += 1;
      socket.destroy();
    });
    return new Promise((resolveListening) => {
      server.listen(options, resolveListening);
    });
  }

  function listeningPort(): string {
    const address = server.address();
    if (address === null || typeof address === 'string') {
      throw new Error('The server does not listen on a TCP port');
    }
    return String(address.port);
  }

  afterEach(async () => {
    await new Promise((resolveClosed) => server.close(resolveClosed));
    if (socketDirectory !== undefined) {
      await rm(socketDirectory, { recursive: true });
      socketDirectory = undefined;
    }
  });

  it('dials the host and port of the parameters, which the target names', async () => {
    await listen({ host: '127.0.0.1', port: 0 });
    const port = listeningPort();
    // Port 1 of localhost is what the authority names; hostaddr is a decoy
    // that this listener, bound to 127.0.0.1 alone, would never receive.
    const url = `postgres://authbase:${SECRET}@localhost:1/authbase?host=127.0.0.1&port=${port}&hostaddr=127.0.0.2`;

    const config = accepted(resolve('reset', url));
    await expect(config.client.connect()).rejects.toThrow();

    expect(config.target).toBe(`127.0.0.1:${port}/authbase`);
    expect(connections).toBe(1);
  });

  it('dials the Unix socket of the host parameter, which the target names', async () => {
    socketDirectory = await mkdtemp(join(tmpdir(), 'authbase-db-'));
    await listen({ path: join(socketDirectory, '.s.PGSQL.6543') });
    const url = `postgres://authbase:${SECRET}@${REMOTE_HOST}:6543/authbase?host=${socketDirectory}`;

    const config = accepted(resolve('reset', url));
    await expect(config.client.connect()).rejects.toThrow();

    expect(config.target).toBe(`Unix socket ${socketDirectory}/.s.PGSQL.6543, database authbase`);
    expect(connections).toBe(1);
  });
});
