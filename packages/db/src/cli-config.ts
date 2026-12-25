import pg from 'pg';

// Throwaway credentials of the local Docker Compose stack (infra/docker).
export const LOCAL_DEV_DATABASE_URL =
  'postgres://authbase:authbase_dev_password@localhost:5432/authbase';

const COMMANDS = ['migrate', 'reset'] as const;
export type CliCommand = (typeof COMMANDS)[number];

// Exact spellings only. Every other way to designate this machine (LOCALHOST,
// 127.0.0.2, 0.0.0.0, a name resolving to it) counts as remote: refusing a
// local database is harmless, accepting a remote one is not.
const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '::1']);

export interface CliConfig {
  command: CliCommand;
  /**
   * Not connected yet. `target` and the reset guard are read from this very
   * client, so they describe the server it connects to.
   */
  client: pg.Client;
  /** Host, port and database name, without credentials: safe to print. */
  target: string;
}

export type CliConfigResult = { ok: true; config: CliConfig } | { ok: false; message: string };

function refuse(message: string): CliConfigResult {
  return { ok: false, message };
}

function isCommand(value: string | undefined): value is CliCommand {
  return COMMANDS.some((command) => command === value);
}

function createClient(url: string, command: CliCommand): pg.Client | undefined {
  try {
    return new pg.Client({ connectionString: url, application_name: `authbase-${command}` });
  } catch {
    // The error of the driver may quote the URL, which carries the password.
    return undefined;
  }
}

/**
 * Describes where `client` connects, from the fields node-postgres connects
 * with. The URL is deliberately never parsed here: node-postgres lets `host`
 * and `port` query parameters replace its authority, percent-decodes the host,
 * and takes what the URL omits from PGHOST, PGPORT and PGDATABASE, so a second
 * reading of the same string can name another server than the one reached.
 */
function describeTarget(client: pg.Client): { label: string; isLocal: boolean } {
  const port = String(client.port);
  const database = client.database ?? '(default database)';

  // node-postgres opens a Unix socket exactly when the host starts with '/'.
  // Such a socket cannot leave this machine: it is local, like a loopback address.
  if (client.host.startsWith('/')) {
    return {
      label: `Unix socket ${client.host}/.s.PGSQL.${port}, database ${database}`,
      isLocal: true,
    };
  }

  const host = client.host.includes(':') ? `[${client.host}]` : client.host;
  return { label: `${host}:${port}/${database}`, isLocal: LOOPBACK_HOSTS.has(client.host) };
}

/**
 * Resolves what the CLI must do from its arguments and environment. `env`
 * supplies NODE_ENV and DATABASE_URL; node-postgres reads the PG* variables
 * from the process environment, and the returned target accounts for them.
 * Refusal messages never include the URL, which carries the password.
 */
export function resolveCliConfig(
  args: readonly string[],
  env: Readonly<Record<string, string | undefined>>,
): CliConfigResult {
  const [command, ...flags] = args;
  if (!isCommand(command)) {
    return refuse('Usage: node dist/cli.js <migrate|reset> [--allow-remote]');
  }
  const unknownFlag = flags.find((flag) => flag !== '--allow-remote');
  if (unknownFlag !== undefined) {
    return refuse(`Unknown option: ${unknownFlag}`);
  }

  const isProduction = env.NODE_ENV === 'production';
  const resetAllowed =
    env.NODE_ENV === undefined || env.NODE_ENV === 'development' || env.NODE_ENV === 'test';
  if (env.DATABASE_URL === undefined && isProduction) {
    return refuse('DATABASE_URL is required when NODE_ENV is production.');
  }
  if (command === 'reset' && !resetAllowed) {
    return refuse('reset is disabled when NODE_ENV is production.');
  }

  const url = env.DATABASE_URL ?? LOCAL_DEV_DATABASE_URL;
  // An unencoded "/", "?" or "#" in the password ends the authority early, so
  // the driver reads the rest of the password as the host, the port or the
  // database, and the printed target then quotes it. Refuse without quoting.
  if (/^postgres(?:ql)?:\/\/[^@/?#]*[/?#].*@/.test(url)) {
    return refuse(
      'DATABASE_URL has an "@" after the end of its host: percent-encode "/", "?", "#" and "@" in the user name and the password.',
    );
  }
  // node-postgres also accepts socket paths, the socket: scheme and relative
  // references. This only narrows what it is given: it designates no target.
  const client = /^postgres(?:ql)?:\/\//.test(url) ? createClient(url, command) : undefined;
  if (client === undefined) {
    return refuse('DATABASE_URL must be a valid postgres:// or postgresql:// connection URL.');
  }

  const target = describeTarget(client);
  if (command === 'reset' && !target.isLocal && !flags.includes('--allow-remote')) {
    return refuse(
      `reset would erase ${target.label}, which is neither a Unix socket nor one of ` +
        `${[...LOOPBACK_HOSTS].join(', ')}. Pass --allow-remote to confirm.`,
    );
  }

  return { ok: true, config: { command, client, target: target.label } };
}
