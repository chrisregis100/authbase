import type { Grant } from 'oidc-provider';

import { userinfoEndpoint } from './discovery.js';

/**
 * Records the same scopes on the userinfo resource indicator that were granted
 * as OIDC scopes (`ADR-0004`, I13). `p1-09` consent calls this after
 * `grant.addOIDCScope(...)`.
 */
export function addResourceScope(grant: Grant, issuer: string, scopes: string): void {
  grant.addResourceScope(userinfoEndpoint(issuer), scopes);
}

export function applyGrantedScopes(grant: Grant, issuer: string, scopes: string): void {
  grant.addOIDCScope(scopes);
  addResourceScope(grant, issuer, scopes);
}
