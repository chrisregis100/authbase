export const SIGNING_ALGORITHMS = ['RS256', 'ES256'] as const;
export type SigningAlgorithm = (typeof SIGNING_ALGORITHMS)[number];

export const DEFAULT_SCOPES = ['openid', 'profile', 'email'] as const;
export const REQUIRED_SCOPE = 'openid';

export const DEFAULT_JWKS_CACHE_TTL_MS = 300_000;
export const DEFAULT_JWKS_COOLDOWN_MS = 30_000;
export const DEFAULT_CLOCK_TOLERANCE_SEC = 30;
export const MAX_CLOCK_TOLERANCE_SEC = 60;
export const DEFAULT_DISCOVERY_CACHE_TTL_MS = 300_000;
export const DEFAULT_HTTP_TIMEOUT_MS = 10_000;

export const ID_TOKEN_TYP = 'JWT';
export const ACCESS_TOKEN_TYP = 'at+jwt';
export const LOGOUT_TOKEN_TYP = 'logout+jwt';
export const BACKCHANNEL_LOGOUT_EVENT = 'http://schemas.openid.net/event/backchannel-logout';

export const RANDOM_BYTES_256 = 32;
export const CODE_VERIFIER_PATTERN = /^[A-Za-z0-9._~-]{43,128}$/;
