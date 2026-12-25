import { describe, expect, it } from 'vitest';

import { parseTrustedProxyPeers, TrustedPeerList } from '../src/server/net/cidr.js';
import { applyResolvedClientHeaders, resolveClient } from '../src/server/net/forwarded.js';

function peers(raw: string): TrustedPeerList {
  const parsed = parseTrustedProxyPeers(raw);
  if (!(parsed instanceof TrustedPeerList)) {
    throw new Error('expected peer list');
  }
  return parsed;
}

describe('SEC-16 forwarded headers', () => {
  it('ignores X-Forwarded-For from an untrusted TCP peer', () => {
    const resolved = resolveClient({
      trustProxy: true,
      trustedPeers: peers('10.0.0.8'),
      remoteAddress: '203.0.113.10',
      forwardedFor: '1.2.3.4',
      forwardedProto: 'https',
      forwardedHost: 'evil.example',
      connectionProto: 'http',
      hostHeader: 'auth.authbase.local',
    });

    expect(resolved.honoredForwardedHeaders).toBe(false);
    expect(resolved.clientIp).toBe('203.0.113.10');
    expect(resolved.clientIp).not.toBe('1.2.3.4');
    expect(resolved.proto).toBe('http');
    expect(resolved.host).toBe('auth.authbase.local');
  });

  it('uses the right-most untrusted hop when the peer is trusted', () => {
    const resolved = resolveClient({
      trustProxy: true,
      trustedPeers: peers('10.0.0.8'),
      remoteAddress: '10.0.0.8',
      forwardedFor: '1.2.3.4, 198.51.100.20',
      forwardedProto: 'https',
      forwardedHost: 'auth.authbase.local',
      connectionProto: 'http',
      hostHeader: 'internal',
    });

    expect(resolved.honoredForwardedHeaders).toBe(true);
    expect(resolved.clientIp).toBe('198.51.100.20');
    expect(resolved.proto).toBe('https');
    expect(resolved.host).toBe('auth.authbase.local');
  });

  it('drops a spoofed X-Forwarded-Host when the resolved host is empty', () => {
    const resolved = resolveClient({
      trustProxy: false,
      trustedPeers: peers('10.0.0.8'),
      remoteAddress: '203.0.113.10',
      forwardedFor: '1.2.3.4',
      forwardedProto: 'https',
      forwardedHost: 'evil.example',
      connectionProto: 'http',
      hostHeader: 'https://evil.example',
    });
    const headers = {
      'x-forwarded-for': '1.2.3.4',
      'x-forwarded-proto': 'https',
      'x-forwarded-host': 'evil.example',
    };

    expect(resolved.host).toBe('');
    applyResolvedClientHeaders(headers, resolved);
    expect(headers['x-forwarded-for']).toBe('203.0.113.10');
    expect(headers['x-forwarded-proto']).toBe('http');
    expect(headers['x-forwarded-host']).toBeUndefined();
  });
});
