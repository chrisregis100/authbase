import pg from 'pg';

// Throwaway credentials of the local Docker Compose stack (infra/docker).
export const LOCAL_DEV_DATABASE_URL =
  'postgres://authbase:authbase_dev_password@localhost:5432/authbase';

const COMMANDS = ['migrate', 'reset', 'seed'] as const;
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
const AT_AFTER_HOST =
  'DATABASE_URL has an "@" after the end of its host: percent-encode "/", "?", "#" and "@" in the user name and the password.';

function decodePercent(value: string): string | undefined {
  try {
    return decodeURIComponent(value);
  } catch {
    return undefined;
  }
}

function stripBrackets(host: string): string {
  return host.startsWith('[') && host.endsWith(']') && host.length >= 2 ? host.slice(1, -1) : host;
}

/** Host of `host[:port]` or `[ipv6][:port]`, without decoding. */
function writtenHost(hostPort: string): string {
  if (hostPort.startsWith('[')) {
    const close = hostPort.indexOf(']');
    return close === -1 ? hostPort : hostPort.slice(0, close + 1);
  }
  const colon = hostPort.indexOf(':');
  return colon === -1 ? hostPort : hostPort.slice(0, colon);
}

function decodedHost(hostPort: string): string | undefined {
  const written = writtenHost(hostPort);
  if (written === '') {
    return '';
  }
  const decoded = decodePercent(stripBrackets(written));
  return decoded === undefined ? undefined : stripBrackets(decoded);
}

/**
 * Database path written in the URL. Undefined when the URL leaves the database
 * out, including an empty path: node-postgres then fills `client.database`
 * from PGDATABASE or the user name, and an "@" in that value is not a
 * truncated password.
 */
function writtenDatabasePath(tail: string): string | undefined {
  if (!tail.startsWith('/')) {
    return undefined;
  }
  const end = tail.slice(1).search(/[?#]/);
  const path = end === -1 ? tail.slice(1) : tail.slice(1, end + 1);
  return path === '' ? undefined : path;
}

function queryHasHostParam(rest: string): boolean {
  const queryStart = rest.indexOf('?');
  if (queryStart === -1) {
    return false;
  }
  const fragmentStart = rest.indexOf('#', queryStart);
  const query = rest.slice(queryStart + 1, fragmentStart === -1 ? rest.length : fragmentStart);
  for (const segment of query.split('&')) {
    const separator = segment.indexOf('=');
    if (separator === -1) {
      continue;
    }
    const key = decodePercent(segment.slice(0, separator)) ?? segment.slice(0, separator);
    if (key === 'host') {
      return true;
    }
  }
  return false;
}

function omittedHostAccepted(clientHost: string): boolean {
  if (clientHost === 'localhost' || clientHost.startsWith('/')) {
    return true;
  }
  // An empty host is filled from PGHOST, which may be remote.
  const pgHost = process.env.PGHOST;
  return pgHost !== undefined && pgHost !== '' && clientHost === pgHost;
}

/** Expand an IPv6 address so `::ffff:127.0.0.1` and `::ffff:7f00:1` compare equal. */
function ipv6Hextets(host: string): number[] | undefined {
  if (!host.includes(':') || host.includes('/')) {
    return undefined;
  }
  const lower = host.toLowerCase();
  const halves = lower.split('::');
  if (halves.length > 2) {
    return undefined;
  }

  const parseSide = (side: string): number[] | undefined => {
    if (side === '') {
      return [];
    }
    const parts = side.split(':');
    const hextets: number[] = [];
    for (const [index, part] of parts.entries()) {
      if (part.includes('.')) {
        if (index !== parts.length - 1) {
          return undefined;
        }
        const octets = part.split('.').map((octet) => Number(octet));
        if (
          octets.length !== 4 ||
          octets.some((octet) => !Number.isInteger(octet) || octet < 0 || octet > 255)
        ) {
          return undefined;
        }
        hextets.push(
          ((octets[0] ?? 0) << 8) | (octets[1] ?? 0),
          ((octets[2] ?? 0) << 8) | (octets[3] ?? 0),
        );
        continue;
      }
      if (!/^[0-9a-f]{1,4}$/.test(part)) {
        return undefined;
      }
      hextets.push(Number.parseInt(part, 16));
    }
    return hextets;
  };

  const left = parseSide(halves[0] ?? '');
  const right = halves.length === 2 ? parseSide(halves[1] ?? '') : [];
  if (left === undefined || right === undefined) {
    return undefined;
  }
  if (halves.length === 1) {
    return left.length === 8 ? left : undefined;
  }
  const missing = 8 - left.length - right.length;
  if (missing < 0) {
    return undefined;
  }
  return [...left, ...Array.from({ length: missing }, () => 0), ...right];
}

function hostsEqual(left: string, right: string): boolean {
  if (left === right) {
    return true;
  }
  const leftHextets = ipv6Hextets(left);
  const rightHextets = ipv6Hextets(right);
  return (
    leftHextets !== undefined &&
    rightHextets !== undefined &&
    leftHextets.every((hextet, index) => hextet === rightHextets[index])
  );
}

function writtenHostMatchesClient(written: string, clientHost: string): boolean {
  if (written === '') {
    return omittedHostAccepted(clientHost);
  }
  const decoded = decodedHost(written);
  return decoded !== undefined && hostsEqual(decoded, clientHost);
}

/** `localhost`, a name with a dot, a bracketed host, or an IPv4 address. */
function resemblesHost(host: string): boolean {
  const bare = stripBrackets(host);
  return (
    bare === 'localhost' ||
    host.includes('.') ||
    bare.includes('.') ||
    (host.startsWith('[') && host.endsWith(']'))
  );
}

function hostTokenAfterAt(text: string): string {
  if (text.startsWith('[')) {
    const close = text.indexOf(']');
    return close === -1 ? text : text.slice(0, close + 1);
  }
  const end = text.search(/[:/?#&]/);
  return end === -1 ? text : text.slice(0, end);
}

/**
 * True when `after` (the text just past `@`) starts with `host:port`.
 * A numeric port is the shape of a connection target, including a single-label
 * host. Database names such as `db@name` have no port and stay accepted.
 */
function atFollowedByHostPort(after: string): boolean {
  if (after.startsWith('[')) {
    const close = after.indexOf(']');
    return close !== -1 && /^:\d+/.test(after.slice(close + 1));
  }
  const colon = after.search(/[:/?#&]/);
  if (colon <= 0) {
    return /^:\d+/.test(after);
  }
  return after[colon] === ':' && /^\d+/.test(after.slice(colon + 1));
}

/**
 * True when `after` starts with `host/…`. A leftover host without a port is
 * still a connection remainder when the authority lost its userinfo: the next
 * `/` is the real database path, not a suffix of `db@name`.
 */
function atFollowedByHostSlash(after: string): boolean {
  if (after.startsWith('/')) {
    return true;
  }
  const token = hostTokenAfterAt(after);
  return token !== '' && after.slice(token.length).startsWith('/');
}

/** Non-empty host token after `@`, with or without a port or a following path. */
function atFollowedByHostToken(after: string): boolean {
  return hostTokenAfterAt(after) !== '';
}

/**
 * A leftover host that equals `client.host` is harmless only when the authority
 * already had userinfo. Without that `@`, `client.host` is the user name or the
 * default host, so a matching leftover is the real target of a truncated URL.
 */
function leftoverHostMatchesClient(
  token: string,
  decoded: string,
  clientHost: string,
  authorityHasUserinfo: boolean,
): boolean {
  if (!authorityHasUserinfo) {
    return false;
  }
  return hostsEqual(decoded, clientHost) || hostsEqual(stripBrackets(token), clientHost);
}

function leftoverAtLooksLikeHost(
  after: string,
  clientHost: string,
  authorityHasUserinfo: boolean,
): boolean {
  if (after.startsWith('/') || atFollowedByHostPort(after)) {
    return true;
  }
  // Without userinfo, `@host/database` is the real target of a truncated URL.
  // `db@name/extra` stays accepted when the authority still has its `@`.
  if (!authorityHasUserinfo && atFollowedByHostSlash(after)) {
    return true;
  }
  const token = hostTokenAfterAt(after);
  const decoded = decodedHost(token) ?? stripBrackets(token);
  if (
    !authorityHasUserinfo &&
    token !== '' &&
    (hostsEqual(decoded, clientHost) || hostsEqual(stripBrackets(token), clientHost))
  ) {
    return true;
  }
  return (
    (resemblesHost(token) || resemblesHost(decoded)) &&
    !leftoverHostMatchesClient(token, decoded, clientHost, authorityHasUserinfo)
  );
}

/**
 * True when `text` contains `@/`, `@host:port`, or `@` followed by a host-like
 * name that is not a harmless leftover of a URL whose authority already had `@`.
 */
function atSignsLookLikeAnotherHost(
  text: string,
  clientHost: string,
  authorityHasUserinfo: boolean,
): boolean {
  for (let index = 0; index < text.length; index += 1) {
    if (text[index] !== '@') {
      continue;
    }
    if (leftoverAtLooksLikeHost(text.slice(index + 1), clientHost, authorityHasUserinfo)) {
      return true;
    }
  }
  return false;
}

function tailHasBareAtHost(
  tail: string,
  clientHost: string,
  authorityHasUserinfo: boolean,
): boolean {
  if (!tail.startsWith('?') && !tail.startsWith('#')) {
    return false;
  }

  const segments: string[] = [];
  if (tail.startsWith('?')) {
    const fragmentStart = tail.indexOf('#');
    const query = fragmentStart === -1 ? tail.slice(1) : tail.slice(1, fragmentStart);
    segments.push(...query.split('&'));
    if (fragmentStart !== -1) {
      segments.push(tail.slice(fragmentStart + 1));
    }
  } else {
    segments.push(tail.slice(1));
  }

  for (const segment of segments) {
    for (let index = 0; index < segment.length; index += 1) {
      if (segment[index] !== '@') {
        continue;
      }
      const after = segment.slice(index + 1);
      // An "@" after "=" sits in a parameter value, unless what follows is
      // itself a connection remainder (`@host:port` or `@/`). A leaked password
      // can contain both "?" and "=", so "=" alone does not prove a parameter.
      // `@host/x` after "=" stays a parameter value (`?redirect=@host/x`).
      if (
        segment.slice(0, index).includes('=') &&
        !after.startsWith('/') &&
        !atFollowedByHostPort(after)
      ) {
        continue;
      }
      if (leftoverAtLooksLikeHost(after, clientHost, authorityHasUserinfo)) {
        return true;
      }
      // A bare "@host" in a query or fragment is a leaked target, with or
      // without a port. Parameter values such as `user@example.com` were
      // already skipped above.
      if (atFollowedByHostToken(after)) {
        return true;
      }
    }
  }
  return false;
}

/**
 * True when an unencoded "/", "?" or "#" has pushed part of the password past
 * the authority, so the printed target could quote it. The client is built
 * first and is not connected: its host and database are what node-postgres
 * will use. The URL is not compared with `new URL`.
 */
function passwordLeaksPastAuthority(url: string, client: pg.Client): boolean {
  const scheme = DATABASE_URL_SCHEME.exec(url);
  if (scheme === null) {
    return false;
  }

  const rest = url.slice(scheme[0].length);
  const cut = rest.search(/[/?#]/);
  const authority = cut === -1 ? rest : rest.slice(0, cut);
  const tail = cut === -1 ? '' : rest.slice(cut);
  const hostParam = queryHasHostParam(rest);
  const clientHost = client.host;
  const authorityHasUserinfo = authority.includes('@');

  // 1. Last "@" of the authority must introduce the host the client resolved,
  // unless a host= parameter replaced that host.
  if (authorityHasUserinfo && !hostParam) {
    const written = authority.slice(authority.lastIndexOf('@') + 1);
    if (!writtenHostMatchesClient(written, clientHost)) {
      return true;
    }
  }

  // 2. A database written in the URL must not carry a leftover "@/...",
  // "@host:port", "@host/database" without userinfo, or "@other-host". A
  // leftover host equal to client.host is ignored only when the authority
  // already contained "@". Skip this when the URL omits the database:
  // client.database then comes from PGDATABASE or the user name.
  if (
    writtenDatabasePath(tail) !== undefined &&
    atSignsLookLikeAnotherHost(client.database ?? '', clientHost, authorityHasUserinfo)
  ) {
    return true;
  }

  // 3. A query or fragment that starts the tail must not hide a second host,
  // with or without a port. "@" after "=" is a parameter value only when it is
  // not "@host:port" or "@/".
  if (tailHasBareAtHost(tail, clientHost, authorityHasUserinfo)) {
    return true;
  }

  // 4. No userinfo, but an "@" later, and the authority host is not the one
  // the client resolved — unless host= moved the target.
  if (!authority.includes('@') && rest.includes('@') && !hostParam) {
    if (!writtenHostMatchesClient(authority, clientHost)) {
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
    return refuse('Usage: node dist/cli.js <migrate|reset|seed> [--allow-remote]');
  }
  const unknownFlag = flags.find((flag) => flag !== '--allow-remote');
  if (unknownFlag !== undefined) {
    return refuse(`Unknown option: ${unknownFlag}`);
  }

  const isProduction = env.NODE_ENV === 'production';
  const destructiveAllowed =
    env.NODE_ENV === undefined || env.NODE_ENV === 'development' || env.NODE_ENV === 'test';
  if (env.DATABASE_URL === undefined && isProduction) {
    return refuse('DATABASE_URL is required when NODE_ENV is production.');
  }
  if (command === 'reset' && !destructiveAllowed) {
    return refuse('reset is disabled when NODE_ENV is production.');
  }
  if (command === 'seed' && !destructiveAllowed) {
    return refuse('seed is disabled when NODE_ENV is production.');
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
  // The target is described only after this guard.
  if (passwordLeaksPastAuthority(url, client)) {
    return refuse(AT_AFTER_HOST);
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
