import { createServer, type IncomingMessage } from 'node:http';
import { parse } from 'node:url';

import next from 'next';

import { EnvValidationError, formatEnvFailure, loadEnv, type WebEnv } from './env';
import { applyResolvedClientHeaders, resolveClient, type ResolvedClient } from './net/forwarded';
import { proxyToIdp, shouldProxyToIdp } from './proxy-idp';

async function main(): Promise<void> {
  let env;
  try {
    env = loadEnv();
  } catch (error) {
    if (error instanceof EnvValidationError) {
      process.stderr.write(formatEnvFailure(error));
    } else {
      process.stderr.write('Invalid environment\n');
    }
    process.exit(1);
  }

  const dev = env.nodeEnv !== 'production';
  const app = next({ dev, hostname: env.host, port: env.port });
  const handle = app.getRequestHandler();
  const upgradeHandler = app.getUpgradeHandler();
  await app.prepare();

  const server = createServer((req, res) => {
    const resolved = resolveAndApplyClient(req, env);

    if (env.idpApiInternalUrl !== undefined && shouldProxyToIdp(req.url)) {
      void proxyToIdp(req, res, resolved, env.idpApiInternalUrl).catch(() => {
        if (!res.headersSent) {
          res.statusCode = 502;
          res.setHeader('content-type', 'application/json');
          res.end(JSON.stringify({ error: 'bad_gateway' }));
        }
      });
      return;
    }

    const parsedUrl = parse(req.url ?? '/', true);
    void handle(req, res, parsedUrl);
  });

  server.on('upgrade', (req, socket, head) => {
    resolveAndApplyClient(req, env);
    void upgradeHandler(req, socket, head);
  });

  server.listen(env.port, env.host, () => {
    process.stdout.write(`apps/web listening on ${env.host}:${String(env.port)}\n`);
  });
}

function resolveAndApplyClient(req: IncomingMessage, env: WebEnv): ResolvedClient {
  const resolved = resolveClient({
    trustProxy: env.trustProxy,
    trustedPeers: env.trustedProxyPeers,
    remoteAddress: req.socket.remoteAddress,
    forwardedFor: headerValue(req.headers['x-forwarded-for']),
    forwardedProto: headerValue(req.headers['x-forwarded-proto']),
    forwardedHost: headerValue(req.headers['x-forwarded-host']),
    connectionProto: 'http',
    hostHeader: headerValue(req.headers.host),
  });
  applyResolvedClientHeaders(req.headers, resolved);
  return resolved;
}

function headerValue(value: string | string[] | undefined): string | undefined {
  if (Array.isArray(value)) {
    return value[0];
  }
  return value;
}

void main();
