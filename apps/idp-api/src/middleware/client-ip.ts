import { getConnInfo } from '@hono/node-server/conninfo';
import type { Context, MiddlewareHandler } from 'hono';

import type { IdpEnv } from '../config/env.js';
import type { AppEnv, RequestProto } from '../context.js';
import { resolveClient } from '../net/forwarded.js';

export type RemoteAddressReader = (c: Context<AppEnv>) => string | undefined;

export function readRemoteAddress(c: Context<AppEnv>): string | undefined {
  try {
    return getConnInfo(c).remote.address;
  } catch {
    return undefined;
  }
}

export function clientIpMiddleware(
  env: IdpEnv,
  readRemote: RemoteAddressReader = readRemoteAddress,
): MiddlewareHandler<AppEnv> {
  return async (c, next) => {
    const resolved = resolveClient({
      trustProxy: env.trustProxy,
      trustedPeers: env.trustedProxyPeers,
      remoteAddress: readRemote(c),
      forwardedFor: c.req.header('x-forwarded-for'),
      forwardedProto: c.req.header('x-forwarded-proto'),
      forwardedHost: c.req.header('x-forwarded-host'),
      connectionProto: connectionProto(c),
      hostHeader: c.req.header('host'),
    });
    c.set('clientIp', resolved.clientIp);
    c.set('requestProto', resolved.proto);
    c.set('requestHost', resolved.host);
    c.set('tcpPeer', resolved.tcpPeer);
    await next();
  };
}

function connectionProto(c: Context<AppEnv>): RequestProto {
  try {
    const url = new URL(c.req.url);
    return url.protocol === 'https:' ? 'https' : 'http';
  } catch {
    return 'http';
  }
}
