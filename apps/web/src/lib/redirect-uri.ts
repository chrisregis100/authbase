import { RedirectUriSchema } from '@authbase/contracts';

/** Client-side `SEC-08` check. Loopback `http://` is accepted here; production still rejects it. */
export function redirectUriError(uri: string): string | undefined {
  const trimmed = uri.trim();
  if (trimmed.length === 0) {
    return 'L’URI est obligatoire.';
  }
  const parsed = RedirectUriSchema.safeParse(trimmed);
  if (parsed.success) {
    return undefined;
  }
  return parsed.error.issues[0]?.message ?? 'L’URI de redirection est invalide.';
}

export function parseUriLines(value: string): string[] {
  return value
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
}

export function firstUriListError(uris: readonly string[], required: boolean): string | undefined {
  if (required && uris.length === 0) {
    return 'Au moins une URI de redirection est obligatoire.';
  }
  const seen = new Set<string>();
  for (const uri of uris) {
    const error = redirectUriError(uri);
    if (error !== undefined) {
      return error;
    }
    if (seen.has(uri)) {
      return 'Chaque URI ne doit apparaître qu’une fois.';
    }
    seen.add(uri);
  }
  return undefined;
}
