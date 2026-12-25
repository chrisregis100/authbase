import type { IncomingMessage, ServerResponse } from 'node:http';

import type { ResolvedClient } from './net/forwarded';

const IDP_PREFIXES = ['/api/v1/', '/oauth/', '/.well-known/', '/healthz', '/readyz'] as const;

const HOP_BY_HOP = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailers',
  'transfer-encoding',
  'upgrade',
  'host',
]);

export function shouldProxyToIdp(url: string | undefined): boolean {
  if (url === undefined) {
    return false;
  }
  const path = url.split('?')[0] ?? '';
  return IDP_PREFIXES.some((prefix) => path === prefix || path.startsWith(prefix));
}

export async function proxyToIdp(
  req: IncomingMessage,
  res: ServerResponse,
  resolved: ResolvedClient,
  idpApiInternalUrl: string,
): Promise<void> {
  const target = new URL(req.url ?? '/', idpApiInternalUrl);
  const headers = new Headers();
  for (const [name, value] of Object.entries(req.headers)) {
    if (value === undefined || HOP_BY_HOP.has(name.toLowerCase())) {
      continue;
    }
    headers.set(name, Array.isArray(value) ? value.join(', ') : value);
  }
  headers.set('x-forwarded-for', resolved.clientIp);
  headers.set('x-forwarded-proto', resolved.proto);
  headers.set('x-forwarded-host', resolved.host);

  const method = req.method ?? 'GET';
  const body =
    method === 'GET' || method === 'HEAD' ? undefined : new Uint8Array(await readBody(req));

  const upstream = await fetch(target, {
    method,
    headers,
    body,
    redirect: 'manual',
  });

  res.statusCode = upstream.status;
  upstream.headers.forEach((value, name) => {
    if (name.toLowerCase() === 'set-cookie' || HOP_BY_HOP.has(name.toLowerCase())) {
      return;
    }
    res.setHeader(name, value);
  });
  const setCookies = upstream.headers.getSetCookie();
  if (setCookies.length > 0) {
    res.setHeader('set-cookie', setCookies);
  }

  const buffer = Buffer.from(await upstream.arrayBuffer());
  res.end(buffer);
}

async function readBody(req: IncomingMessage): Promise<Buffer> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) {
    if (typeof chunk === 'string') {
      chunks.push(Buffer.from(chunk));
      continue;
    }
    if (chunk instanceof Uint8Array) {
      chunks.push(Buffer.from(chunk));
    }
  }
  return Buffer.concat(chunks);
}
