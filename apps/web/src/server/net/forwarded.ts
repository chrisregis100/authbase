import type { IncomingHttpHeaders } from 'node:http';

import type { TrustedPeerList } from './cidr';
import { parseIpHop } from './ip';

export type RequestProto = 'http' | 'https';

export interface ResolveClientInput {
  readonly trustProxy: boolean;
  readonly trustedPeers: TrustedPeerList;
  readonly remoteAddress: string | undefined;
  readonly forwardedFor: string | undefined;
  readonly forwardedProto: string | undefined;
  readonly forwardedHost: string | undefined;
  readonly connectionProto: RequestProto;
  readonly hostHeader: string | undefined;
}

export interface ResolvedClient {
  readonly clientIp: string;
  readonly proto: RequestProto;
  readonly host: string;
  readonly tcpPeer: string;
  readonly honoredForwardedHeaders: boolean;
}

/** Rewrite `X-Forwarded-*` from the SEC-16 resolution so a client value cannot survive. */
export function applyResolvedClientHeaders(
  headers: IncomingHttpHeaders,
  resolved: ResolvedClient,
): void {
  headers['x-forwarded-for'] = resolved.clientIp;
  headers['x-forwarded-proto'] = resolved.proto;
  if (resolved.host.length > 0) {
    headers['x-forwarded-host'] = resolved.host;
    return;
  }
  delete headers['x-forwarded-host'];
}

const FALLBACK_IP = '0.0.0.0';

/**
 * `SEC-16`: honor `X-Forwarded-*` only when the direct TCP peer is trusted.
 * Client IP is the right-most untrusted hop so a spoofed left-most value cannot
 * override the address the trusted proxy wrote.
 */
export function resolveClient(input: ResolveClientInput): ResolvedClient {
  const tcpPeer = parseIpHop(input.remoteAddress ?? '') ?? FALLBACK_IP;
  const peerTrusted = input.trustProxy && input.trustedPeers.has(tcpPeer);

  if (!peerTrusted) {
    return {
      clientIp: tcpPeer,
      proto: input.connectionProto,
      host: sanitizeHost(input.hostHeader) ?? '',
      tcpPeer,
      honoredForwardedHeaders: false,
    };
  }

  return {
    clientIp: clientIpFromForwarded(input.forwardedFor, tcpPeer, input.trustedPeers),
    proto: protoFromForwarded(input.forwardedProto) ?? input.connectionProto,
    host: sanitizeHost(firstHop(input.forwardedHost)) ?? sanitizeHost(input.hostHeader) ?? '',
    tcpPeer,
    honoredForwardedHeaders: true,
  };
}

function clientIpFromForwarded(
  forwardedFor: string | undefined,
  tcpPeer: string,
  trustedPeers: TrustedPeerList,
): string {
  const hops = parseForwardedFor(forwardedFor);
  if (hops.length === 0) {
    return tcpPeer;
  }

  for (let index = hops.length - 1; index >= 0; index -= 1) {
    const hop = hops[index];
    if (hop !== undefined && !trustedPeers.has(hop)) {
      return hop;
    }
  }

  return hops[0] ?? tcpPeer;
}

function parseForwardedFor(header: string | undefined): string[] {
  if (header === undefined || header.trim().length === 0) {
    return [];
  }
  const hops: string[] = [];
  for (const token of header.split(',')) {
    const hop = parseIpHop(token);
    if (hop !== undefined) {
      hops.push(hop);
    }
  }
  return hops;
}

function protoFromForwarded(header: string | undefined): RequestProto | undefined {
  const value = firstHop(header)?.toLowerCase();
  if (value === 'http' || value === 'https') {
    return value;
  }
  return undefined;
}

function firstHop(header: string | undefined): string | undefined {
  if (header === undefined) {
    return undefined;
  }
  const first = header.split(',')[0]?.trim();
  return first !== undefined && first.length > 0 ? first : undefined;
}

function sanitizeHost(value: string | undefined): string | undefined {
  if (value === undefined) {
    return undefined;
  }
  const trimmed = value.trim();
  if (trimmed.length === 0 || /[\s/\\]/.test(trimmed) || trimmed.includes('://')) {
    return undefined;
  }
  return trimmed;
}
