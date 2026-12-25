export function readBearerToken(authorization: string | undefined): string | undefined {
  if (authorization === undefined) {
    return undefined;
  }
  const match = /^Bearer\s+(\S+)$/i.exec(authorization.trim());
  const token = match?.[1];
  if (token === undefined || token.length === 0) {
    return undefined;
  }
  return token;
}

export function wwwAuthenticateInvalidToken(): string {
  return 'Bearer error="invalid_token"';
}

export function wwwAuthenticateInsufficientScope(): string {
  return 'Bearer error="insufficient_scope"';
}
