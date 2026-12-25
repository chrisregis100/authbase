import { createServer } from 'node:http';
import { parse } from 'node:url';

import next from 'next';

import { EnvValidationError, formatEnvFailure, loadEnv } from './env';
import { resolveClient } from './net/forwarded';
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
  await app.prepare();

  const server = createServer((req, res) => {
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

    req.headers['x-forwarded-for'] = resolved.clientIp;
    req.headers['x-forwarded-proto'] = resolved.proto;
    if (resolved.host.length > 0) {
      req.headers['x-forwarded-host'] = resolved.host;
    }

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

  server.listen(env.port, env.host, () => {
    process.stdout.write(`apps/web listening on ${env.host}:${String(env.port)}\n`);
  });
}

function headerValue(value: string | string[] | undefined): string | undefined {
  if (Array.isArray(value)) {
    return value[0];
  }
  return value;
}

void main();
