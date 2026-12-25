// Throwaway credentials of the local Docker Compose stack (infra/docker).
export const LOCAL_DEV_DATABASE_URL =
  'postgres://authbase:authbase_dev_password@localhost:5432/authbase';

const COMMANDS = ['migrate', 'reset'] as const;
export type CliCommand = (typeof COMMANDS)[number];

const LOCAL_HOSTNAMES = new Set(['localhost', '127.0.0.1', '[::1]']);

export interface CliConfig {
  command: CliCommand;
  url: string;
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

/**
 * Resolves what the CLI must do from its arguments and environment. Refusal
 * messages never include the URL, which carries the password.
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
  if (env.DATABASE_URL === undefined && isProduction) {
    return refuse('DATABASE_URL is required when NODE_ENV is production.');
  }
  if (!URL.canParse(env.DATABASE_URL ?? LOCAL_DEV_DATABASE_URL)) {
    return refuse('DATABASE_URL is not a valid URL.');
  }
  const url = new URL(env.DATABASE_URL ?? LOCAL_DEV_DATABASE_URL);
  if (url.protocol !== 'postgres:' && url.protocol !== 'postgresql:') {
    return refuse('DATABASE_URL must use the postgres:// scheme.');
  }

  if (command === 'reset') {
    if (isProduction) {
      return refuse('reset is disabled when NODE_ENV is production.');
    }
    if (!LOCAL_HOSTNAMES.has(url.hostname) && !flags.includes('--allow-remote')) {
      return refuse(
        `reset would erase a database on ${url.hostname}, which is not this machine. ` +
          'Pass --allow-remote to confirm.',
      );
    }
  }

  return {
    ok: true,
    config: { command, url: url.toString(), target: `${url.host}${url.pathname}` },
  };
}
