import { z } from 'zod';

export const SCOPES = ['openid', 'profile', 'email', 'offline_access'] as const;
export const ScopeSchema = z.enum(SCOPES);
export type Scope = z.infer<typeof ScopeSchema>;

export const REQUIRED_SCOPE = 'openid' satisfies Scope;

/**
 * User claims released by each scope in `id_token` and `/oauth/userinfo` (specification, section
 * 3.3). `users.role` is never a claim: the platform role stays internal to AuthBase.
 */
export const SCOPE_CLAIMS = {
  openid: ['sub'],
  profile: ['name', 'picture', 'updated_at'],
  email: ['email', 'email_verified'],
  offline_access: [],
} as const satisfies Record<Scope, readonly string[]>;

export type UserClaimName = (typeof SCOPE_CLAIMS)[Scope][number];

export function claimsForScopes(scopes: readonly Scope[]): UserClaimName[] {
  const claims = new Set<UserClaimName>();
  for (const scope of SCOPES) {
    if (scopes.includes(scope)) {
      for (const claim of SCOPE_CLAIMS[scope]) {
        claims.add(claim);
      }
    }
  }
  return [...claims];
}

/** Set of scopes granted to or requested by a client: no duplicate, and always `openid`. */
export const ScopeSetSchema = z
  .array(ScopeSchema)
  .min(1)
  .refine((scopes) => new Set(scopes).size === scopes.length, {
    error: 'Chaque scope ne doit apparaître qu’une fois.',
  })
  .refine((scopes) => scopes.includes(REQUIRED_SCOPE), {
    error: 'Le scope openid est obligatoire.',
  });

/** Splits the space-delimited `scope` parameter of OAuth 2.0 (RFC 6749, section 3.3). */
export function parseScopeParameter(scope: string): string[] {
  return scope.split(' ').filter((token) => token !== '');
}
