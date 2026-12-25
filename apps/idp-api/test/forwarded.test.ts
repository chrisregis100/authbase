import { describe, expect, it } from 'vitest';

import { parseTrustedProxyPeers, TrustedPeerList } from '../src/net/cidr.js';
import { resolveClient } from '../src/net/forwarded.js';

function peers(raw: string): TrustedPeerList {
  const parsed = parseTrustedProxyPeers(raw);
  if (!(parsed instanceof TrustedPeerList)) {
    throw new Error('invalid peers');
  }
  return parsed;
}

describe('resolveClient SEC-16', () => {
  it('ignores X-Forwarded-For from an untrusted TCP peer', () => {
    const resolved = resolveClient({
      trustProxy: true,
      trustedPeers: peers('192.0.2.50'),
      remoteAddress: '203.0.113.10',
      forwardedFor: '1.2.3.4',
      forwardedProto: 'https',
      forwardedHost: 'evil.example',
      connectionProto: 'http',
      hostHeader: 'idp.internal',
    });
    expect(resolved.clientIp).toBe('203.0.113.10');
    expect(resolved.clientIp).not.toBe('1.2.3.4');
    expect(resolved.proto).toBe('http');
    expect(resolved.host).toBe('idp.internal');
    expect(resolved.honoredForwardedHeaders).toBe(false);
  });

  it('honors the forwarded client IP from a trusted peer', () => {
    const resolved = resolveClient({
      trustProxy: true,
      trustedPeers: peers('192.0.2.50'),
      remoteAddress: '192.0.2.50',
      forwardedFor: '1.2.3.4',
      forwardedProto: 'https',
      forwardedHost: 'auth.authbase.local',
      connectionProto: 'http',
      hostHeader: 'idp.internal',
    });
    expect(resolved.clientIp).toBe('1.2.3.4');
    expect(resolved.proto).toBe('https');
    expect(resolved.host).toBe('auth.authbase.local');
    expect(resolved.honoredForwardedHeaders).toBe(true);
  });

  it('matches a trusted peer presented as IPv4-mapped IPv6', () => {
    const resolved = resolveClient({
      trustProxy: true,
      trustedPeers: peers('192.0.2.50'),
      remoteAddress: '::ffff:192.0.2.50',
      forwardedFor: '198.51.100.20',
      forwardedProto: 'https',
      forwardedHost: 'auth.authbase.local',
      connectionProto: 'http',
      hostHeader: 'idp.internal',
    });
    expect(resolved.clientIp).toBe('198.51.100.20');
  });

  it('picks the right-most untrusted hop and ignores a spoofed left-most value', () => {
    const resolved = resolveClient({
      trustProxy: true,
      trustedPeers: peers('192.0.2.50, 192.0.2.51'),
      remoteAddress: '192.0.2.50',
      forwardedFor: '1.2.3.4, 198.51.100.20, 192.0.2.51',
      forwardedProto: 'https',
      forwardedHost: 'auth.authbase.local',
      connectionProto: 'http',
      hostHeader: 'idp.internal',
    });
    expect(resolved.clientIp).toBe('198.51.100.20');
  });

  it('ignores forwarded headers when TRUST_PROXY is false even if the peer is listed', () => {
    const resolved = resolveClient({
      trustProxy: false,
      trustedPeers: peers('192.0.2.50'),
      remoteAddress: '192.0.2.50',
      forwardedFor: '1.2.3.4',
      forwardedProto: 'https',
      forwardedHost: 'evil.example',
      connectionProto: 'http',
      hostHeader: 'idp.internal',
    });
    expect(resolved.clientIp).toBe('192.0.2.50');
    expect(resolved.proto).toBe('http');
  });
});
