import { describe, expect, it } from 'vitest';

import { parseTrustedProxyPeers, TrustedPeerList } from '../src/net/cidr.js';
import { normalizeIp, parseIpHop } from '../src/net/ip.js';

describe('normalizeIp', () => {
  it('canonicalizes IPv4-mapped IPv6 to dotted IPv4', () => {
    expect(normalizeIp('::ffff:192.0.2.10')).toBe('192.0.2.10');
    expect(normalizeIp('::FFFF:192.0.2.10')).toBe('192.0.2.10');
  });

  it('strips brackets and zone identifiers', () => {
    expect(normalizeIp('[2001:db8::1]')).toBe('2001:db8::1');
    expect(normalizeIp('fe80::1%eth0')).toBe('fe80::1');
  });
});

describe('parseIpHop', () => {
  it('reads IPv4 and IPv6 hops with optional ports', () => {
    expect(parseIpHop('192.0.2.10:443')).toBe('192.0.2.10');
    expect(parseIpHop('[2001:db8::1]:443')).toBe('2001:db8::1');
  });

  it('rejects unknown and empty hops', () => {
    expect(parseIpHop('unknown')).toBeUndefined();
    expect(parseIpHop('')).toBeUndefined();
  });
});

describe('TrustedPeerList', () => {
  it('matches CIDR ranges and mapped addresses', () => {
    const parsed = parseTrustedProxyPeers('10.0.0.0/8, ::ffff:192.0.2.8');
    expect(parsed).toBeInstanceOf(TrustedPeerList);
    if (parsed instanceof TrustedPeerList) {
      expect(parsed.has('10.9.8.7')).toBe(true);
      expect(parsed.has('192.0.2.8')).toBe(true);
      expect(parsed.has('::ffff:192.0.2.8')).toBe(true);
      expect(parsed.has('192.0.2.9')).toBe(false);
    }
  });
});
