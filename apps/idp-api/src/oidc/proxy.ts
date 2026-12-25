import type { IncomingMessage } from 'node:http';

import type { RequestProto } from '../context.js';

/**
 * Rewrites `X-Forwarded-*` on the Node request so `oidc-provider` (`proxy: true`)
 * only sees values already resolved by `SEC-16`. Spoofed headers from an
 * untrusted TCP peer cannot change issuer, cookie `Secure`, or redirect URLs.
 */
export function applyTrustedForwardedHeaders(
  incoming: IncomingMessage,
  resolved: {
    readonly proto: RequestProto;
    readonly host: string;
    readonly clientIp: string;
  },
): void {
  incoming.headers['x-forwarded-proto'] = resolved.proto;
  incoming.headers['x-forwarded-host'] = resolved.host;
  incoming.headers['x-forwarded-for'] = resolved.clientIp;
  if (resolved.host.length > 0) {
    incoming.headers.host = resolved.host;
  }
}
