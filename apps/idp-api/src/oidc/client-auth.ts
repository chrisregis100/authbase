/**
 * Maps `client_secret_post` onto HTTP Basic so a confidential client registered
 * as `client_secret_basic` can still authenticate either way (spec 3.1).
 */
export function normalizeClientAuth(input: {
  readonly body: string;
  readonly authorization: string | undefined;
}): { readonly body: string; readonly authorization: string | undefined } {
  if (input.authorization !== undefined && input.authorization.length > 0) {
    return input;
  }
  const params = new URLSearchParams(input.body);
  const clientId = params.get('client_id');
  const clientSecret = params.get('client_secret');
  if (
    clientId === null ||
    clientId.length === 0 ||
    clientSecret === null ||
    clientSecret.length === 0
  ) {
    return input;
  }
  params.delete('client_secret');
  const basic = Buffer.from(`${clientId}:${clientSecret}`, 'utf8').toString('base64');
  return {
    body: params.toString(),
    authorization: `Basic ${basic}`,
  };
}

export function clientIdFromTokenRequest(input: {
  readonly body: string;
  readonly authorization: string | undefined;
}): string | undefined {
  const basic = clientIdFromBasic(input.authorization);
  if (basic !== undefined) {
    return basic;
  }
  const clientId = new URLSearchParams(input.body).get('client_id');
  if (clientId === null || clientId.length === 0) {
    return undefined;
  }
  return clientId;
}

function clientIdFromBasic(authorization: string | undefined): string | undefined {
  if (authorization === undefined) {
    return undefined;
  }
  const match = /^Basic\s+(\S+)$/i.exec(authorization.trim());
  const encoded = match?.[1];
  if (encoded === undefined) {
    return undefined;
  }
  try {
    const decoded = Buffer.from(encoded, 'base64').toString('utf8');
    const separator = decoded.indexOf(':');
    if (separator <= 0) {
      return undefined;
    }
    return decoded.slice(0, separator);
  } catch {
    return undefined;
  }
}
