import type { IncomingMessage } from 'node:http';
import { PassThrough } from 'node:stream';

export async function readIncomingBody(incoming: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of incoming) {
    chunks.push(typeof chunk === 'string' ? Buffer.from(chunk) : Buffer.from(chunk as Uint8Array));
  }
  return Buffer.concat(chunks).toString('utf8');
}

export interface ProviderRequestRewrite {
  readonly method: string;
  readonly url: string;
  readonly body: string;
  readonly authorization?: string;
}

/**
 * Node destroys `IncomingMessage` after the body is consumed. Give
 * `oidc-provider` a fresh readable that still carries the original headers
 * and socket (`SEC-16` / secure cookies).
 *
 * `enableHttpPostMethods` is left off: it requires `SameSite=None`, which
 * `SEC-06` forbids. POST `/oauth/authorize` is rewritten to GET so the
 * engine can serve the spec's POST authorize without weakening cookies.
 */
export function rewriteProviderRequest(
  incoming: IncomingMessage,
  rewrite: ProviderRequestRewrite,
): IncomingMessage {
  const replay = new PassThrough();
  replay.end(rewrite.body);
  const wrapped = replay as unknown as IncomingMessage;
  wrapped.headers = { ...incoming.headers };
  wrapped.rawHeaders = incoming.rawHeaders;
  wrapped.method = rewrite.method;
  wrapped.url = rewrite.url;
  wrapped.httpVersion = incoming.httpVersion;
  wrapped.httpVersionMajor = incoming.httpVersionMajor;
  wrapped.httpVersionMinor = incoming.httpVersionMinor;
  wrapped.socket = incoming.socket;
  wrapped.complete = true;
  if (rewrite.method === 'GET' || rewrite.method === 'HEAD') {
    delete wrapped.headers['content-type'];
    delete wrapped.headers['content-length'];
    delete wrapped.headers['transfer-encoding'];
  } else {
    wrapped.headers['content-length'] = String(Buffer.byteLength(rewrite.body));
  }
  if (rewrite.authorization !== undefined) {
    wrapped.headers.authorization = rewrite.authorization;
  }
  Object.defineProperty(wrapped, 'connection', {
    configurable: true,
    enumerable: true,
    get: () => incoming.socket,
  });
  return wrapped;
}
