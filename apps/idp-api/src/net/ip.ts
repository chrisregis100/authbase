import { isIP } from 'node:net';

const IPV4_MAPPED_PREFIX = '::ffff:';

/** Drops brackets, zone identifiers and surrounding whitespace. */
export function stripIpDecorations(value: string): string {
  let candidate = value.trim();
  if (candidate.startsWith('[') && candidate.includes(']')) {
    const end = candidate.indexOf(']');
    candidate = candidate.slice(1, end);
  }
  const zone = candidate.indexOf('%');
  if (zone !== -1) {
    candidate = candidate.slice(0, zone);
  }
  return candidate;
}

/**
 * Canonical IP used for peer matching and client identity.
 * IPv4-mapped IPv6 (`::ffff:a.b.c.d`) becomes dotted IPv4 so a peer listed as
 * either form matches the other.
 */
export function normalizeIp(value: string): string | undefined {
  const stripped = stripIpDecorations(value);
  if (stripped.length === 0) {
    return undefined;
  }

  const mapped = ipv4FromMapped(stripped);
  if (mapped !== undefined) {
    return mapped;
  }

  const family = isIP(stripped);
  if (family === 4) {
    return stripped;
  }
  if (family === 6) {
    return stripped.toLowerCase();
  }
  return undefined;
}

export function ipFamily(value: string): 4 | 6 | undefined {
  const normalized = normalizeIp(value);
  if (normalized === undefined) {
    return undefined;
  }
  const family = isIP(normalized);
  return family === 4 || family === 6 ? family : undefined;
}

function ipv4FromMapped(value: string): string | undefined {
  const lower = value.toLowerCase();
  if (!lower.startsWith(IPV4_MAPPED_PREFIX)) {
    return undefined;
  }
  const tail = lower.slice(IPV4_MAPPED_PREFIX.length);
  if (isIP(tail) === 4) {
    return tail;
  }
  return undefined;
}

/**
 * Reads a hop from `X-Forwarded-For` or a TCP peer: IP, optional port, optional brackets.
 * Returns `undefined` when the token is not a usable IP.
 */
export function parseIpHop(value: string): string | undefined {
  const trimmed = value.trim();
  if (trimmed.length === 0 || trimmed.toLowerCase() === 'unknown') {
    return undefined;
  }

  if (trimmed.startsWith('[')) {
    const end = trimmed.indexOf(']');
    if (end === -1) {
      return undefined;
    }
    return normalizeIp(trimmed.slice(1, end));
  }

  const colonCount = trimmed.split(':').length - 1;
  if (colonCount === 1) {
    const [host, port] = trimmed.split(':');
    if (host !== undefined && port !== undefined && /^\d+$/.test(port)) {
      return normalizeIp(host);
    }
  }

  return normalizeIp(trimmed);
}
