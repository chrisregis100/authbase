import { BlockList } from 'node:net';

import { ipFamily, normalizeIp } from './ip.js';

export interface ParsedPeer {
  readonly address: string;
  readonly prefix: number;
  readonly family: 4 | 6;
}

export class TrustedPeerList {
  readonly #blockList: BlockList;
  readonly peers: readonly ParsedPeer[];

  constructor(peers: readonly ParsedPeer[]) {
    this.peers = peers;
    this.#blockList = new BlockList();
    for (const peer of peers) {
      const type = peer.family === 4 ? 'ipv4' : 'ipv6';
      if (peer.prefix === (peer.family === 4 ? 32 : 128)) {
        this.#blockList.addAddress(peer.address, type);
      } else {
        this.#blockList.addSubnet(peer.address, peer.prefix, type);
      }
    }
  }

  has(address: string): boolean {
    const normalized = normalizeIp(address);
    if (normalized === undefined) {
      return false;
    }
    const family = ipFamily(normalized);
    if (family === undefined) {
      return false;
    }
    return this.#blockList.check(normalized, family === 4 ? 'ipv4' : 'ipv6');
  }
}

export function parseTrustedProxyPeers(
  raw: string | undefined,
): TrustedPeerList | { error: string } {
  if (raw === undefined || raw.trim().length === 0) {
    return { error: 'TRUSTED_PROXY_PEERS' };
  }

  const peers: ParsedPeer[] = [];
  for (const token of raw.split(',')) {
    const parsed = parsePeerToken(token);
    if (parsed === undefined) {
      return { error: 'TRUSTED_PROXY_PEERS' };
    }
    peers.push(parsed);
  }

  if (peers.length === 0) {
    return { error: 'TRUSTED_PROXY_PEERS' };
  }

  return new TrustedPeerList(peers);
}

export function parsePeerToken(token: string): ParsedPeer | undefined {
  const trimmed = token.trim();
  if (trimmed.length === 0) {
    return undefined;
  }

  const slash = trimmed.lastIndexOf('/');
  const addressPart = slash === -1 ? trimmed : trimmed.slice(0, slash);
  const prefixPart = slash === -1 ? undefined : trimmed.slice(slash + 1);
  const address = normalizeIp(addressPart);
  if (address === undefined) {
    return undefined;
  }
  const family = ipFamily(address);
  if (family === undefined) {
    return undefined;
  }

  const maxPrefix = family === 4 ? 32 : 128;
  if (prefixPart === undefined) {
    return { address, prefix: maxPrefix, family };
  }
  if (!/^[0-9]{1,3}$/.test(prefixPart)) {
    return undefined;
  }
  const prefix = Number(prefixPart);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > maxPrefix) {
    return undefined;
  }
  return { address, prefix, family };
}
