export class CookieJar {
  readonly #cookies = new Map<string, string>();

  absorb(response: Response): void {
    for (const header of response.headers.getSetCookie()) {
      const pair = header.split(';', 1)[0];
      if (pair === undefined) {
        continue;
      }
      const separator = pair.indexOf('=');
      if (separator <= 0) {
        continue;
      }
      const name = pair.slice(0, separator).trim();
      const value = pair.slice(separator + 1);
      if (value.length === 0) {
        this.#cookies.delete(name);
        continue;
      }
      this.#cookies.set(name, value);
    }
  }

  header(): string {
    return [...this.#cookies.entries()].map(([name, value]) => `${name}=${value}`).join('; ');
  }

  get(name: string): string | undefined {
    return this.#cookies.get(name);
  }
}

export interface JsonResult<T> {
  readonly response: Response;
  readonly body: T;
}

export async function fetchManual(
  url: string,
  init: RequestInit & { jar?: CookieJar } = {},
): Promise<Response> {
  const headers = new Headers(init.headers);
  if (init.jar !== undefined) {
    const cookie = init.jar.header();
    if (cookie.length > 0) {
      headers.set('cookie', cookie);
    }
  }
  const response = await fetch(url, { ...init, headers, redirect: 'manual' });
  init.jar?.absorb(response);
  return response;
}

export function locationOf(response: Response, base: string): URL {
  const location = response.headers.get('location');
  if (location === null) {
    throw new Error(`expected Location header, got ${String(response.status)}`);
  }
  return new URL(location, base);
}

export function basicAuth(clientId: string, clientSecret: string): string {
  return `Basic ${Buffer.from(`${clientId}:${clientSecret}`, 'utf8').toString('base64')}`;
}
