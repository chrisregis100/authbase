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

const DATABASE_URL_SCHEME = /^postgres(?:ql)?:\/\//;

const PASSWORD_LEAK_MESSAGE =
  'DATABASE_URL has an "@" after the end of its host: percent-encode "/", "?", "#" and "@" in the user name and the password.';

const IPV4 = /^(?:\d{1,3}\.){3}\d{1,3}$/;

interface UrlParts {
  rest: string;
  authority: string;
  tail: string;
}

function splitUrl(url: string): UrlParts | undefined {
  const scheme = DATABASE_URL_SCHEME.exec(url);
  if (scheme === null) {
    return undefined;
  }
  const rest = url.slice(scheme[0].length);
  let end = rest.length;
  for (let index = 0; index < rest.length; index += 1) {
    const character = rest[index];
    if (character === '/' || character === '?' || character === '#') {
      end = index;
      break;
    }
  }
  return { rest, authority: rest.slice(0, end), tail: rest.slice(end) };
}

function decodePart(value: string): string | undefined {
  try {
    return decodeURIComponent(value);
  } catch {
    return undefined;
  }
}

/** Host spelling without an optional `:port`, keeping IPv6 brackets. */
function hostWithoutPort(text: string): string {
  if (text.startsWith('[')) {
    const close = text.indexOf(']');
    return close === -1 ? text : text.slice(0, close + 1);
  }
  const colon = text.indexOf(':');
  return colon === -1 ? text : text.slice(0, colon);
}

function stripIpv6Brackets(host: string): string {
  if (host.startsWith('[') && host.endsWith(']') && host.length >= 2) {
    return host.slice(1, -1);
  }
  return host;
}

function decodedHost(raw: string): string | undefined {
  const decoded = decodePart(raw);
  return decoded === undefined ? undefined : stripIpv6Brackets(decoded);
}

function queryOf(rest: string): string | undefined {
  const hash = rest.indexOf('#');
  const beforeHash = hash === -1 ? rest : rest.slice(0, hash);
  const mark = beforeHash.indexOf('?');
  return mark === -1 ? undefined : beforeHash.slice(mark + 1);
}

function queryHasHostParam(rest: string): boolean {
  const query = queryOf(rest);
  if (query === undefined) {
    return false;
  }
  for (const segment of query.split('&')) {
    const equals = segment.indexOf('=');
    const rawKey = equals === -1 ? segment : segment.slice(0, equals);
    const key = decodePart(rawKey) ?? rawKey;
    if (key === 'host') {
      return true;
    }
  }
  return false;
}

function looksLikeHost(value: string): boolean {
  const bare = stripIpv6Brackets(value);
  return (
    bare === 'localhost' ||
    (value.startsWith('[') && value.endsWith(']') && value.length > 2) ||
    IPV4.test(bare) ||
    bare.includes('.')
  );
}

/** Host token at the start of `text`: `[...]`, or a run until `: / ? # @`. */
function leadingHost(text: string): string | undefined {
  if (text.startsWith('[')) {
    const close = text.indexOf(']');
    return close <= 1 ? undefined : text.slice(0, close + 1);
  }
  let index = 0;
  while (index < text.length) {
    const character = text[index] ?? '';
    if (
      character === ':' ||
      character === '/' ||
      character === '?' ||
      character === '#' ||
      character === '@'
    ) {
      break;
    }
    index += 1;
  }
  return index === 0 ? undefined : text.slice(0, index);
}

function hostDiffers(candidate: string, clientHost: string): boolean {
  const decoded = decodedHost(candidate);
  if (decoded === undefined) {
    return true;
  }
  return decoded !== clientHost && candidate !== clientHost;
}

/**
 * True when `text` has an `@` followed by `/`, or by a host-looking token
 * other than `clientHost`.
 */
function atHidesAnotherHost(text: string, clientHost: string): boolean {
  for (let index = 0; index < text.length; index += 1) {
    if (text[index] !== '@') {
      continue;
    }
    const after = text.slice(index + 1);
    if (after.startsWith('/')) {
      return true;
    }
    const candidate = leadingHost(after);
    if (candidate !== undefined && looksLikeHost(candidate) && hostDiffers(candidate, clientHost)) {
      return true;
    }
  }
  return false;
}

function emptyHostMatchesClient(clientHost: string): boolean {
  if (clientHost === 'localhost' || clientHost.startsWith('/')) {
    return true;
  }
  // An omitted host is filled from PGHOST; that is not a leak.
  const pgHost = process.env.PGHOST;
  return pgHost !== undefined && pgHost !== '' && clientHost === pgHost;
}

function isIpv6Host(host: string): boolean {
  return host.includes(':');
}

function writtenHostAgrees(rawHost: string, clientHost: string): boolean {
  if (rawHost === '') {
    return emptyHostMatchesClient(clientHost);
  }
  const decoded = decodedHost(rawHost);
  if (decoded === undefined) {
    return false;
  }
  if (decoded === clientHost) {
    return true;
  }
  // node-postgres canonicalizes IPv6 (`::ffff:127.0.0.1` → `::ffff:7f00:1`).
  return isIpv6Host(decoded) && isIpv6Host(clientHost);
}

function authorityHostRaw(authority: string): string {
  const at = authority.lastIndexOf('@');
  const hostPort = at === -1 ? authority : authority.slice(at + 1);
  return hostWithoutPort(hostPort);
}

/**
 * True when an unencoded "/", "?" or "#" ended the authority early, so the
 * driver read the rest of the password as host, port, database or query.
 * The decision uses the host and database of `client`, not a second URL parser.
 */
function passwordLeaksPastAuthority(url: string, client: pg.Client): boolean {
  const parts = splitUrl(url);
  if (parts === undefined) {
    return false;
  }
  const { rest, authority, tail } = parts;
  const hostOverridden = queryHasHostParam(rest);
  const clientHost = client.host;

  if (authority.includes('@') && !hostOverridden) {
    if (!writtenHostAgrees(authorityHostRaw(authority), clientHost)) {
      return true;
    }
  }

  const database = client.database;
  if (database !== undefined && atHidesAnotherHost(database, clientHost)) {
    return true;
  }

  if (tail.startsWith('?') || tail.startsWith('#')) {
    const body = tail.slice(1);
    const segments = tail.startsWith('?') ? body.split('&') : [body];
    for (const segment of segments) {
      const equals = segment.indexOf('=');
      const limit = equals === -1 ? segment.length : equals;
      for (let index = 0; index < limit; index += 1) {
        if (segment[index] !== '@') {
          continue;
        }
        const after = segment.slice(index + 1);
        if (after.startsWith('/')) {
          return true;
        }
        const candidate = leadingHost(after);
        if (
          candidate !== undefined &&
          looksLikeHost(candidate) &&
          hostDiffers(candidate, clientHost)
        ) {
          return true;
        }
      }
    }
  }

  if (!authority.includes('@') && rest.includes('@') && !hostOverridden) {
    if (!writtenHostAgrees(authorityHostRaw(authority), clientHost)) {
      return true;
    }
  }

  return false;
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
  // node-postgres also accepts socket paths, the socket: scheme and relative
  // references. This only narrows what it is given: it designates no target.
  const client = DATABASE_URL_SCHEME.test(url) ? createClient(url, command) : undefined;
  if (client === undefined) {
    return refuse('DATABASE_URL must be a valid postgres:// or postgresql:// connection URL.');
  }
  // An unencoded "/", "?" or "#" in the password ends the authority early, so
  // the driver reads the rest of the password as the host, the port or the
  // database, and the printed target then quotes it. Refuse without quoting.
  // The client is built first so the guard can read the host it resolved.
  if (passwordLeaksPastAuthority(url, client)) {
    return refuse(PASSWORD_LEAK_MESSAGE);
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
