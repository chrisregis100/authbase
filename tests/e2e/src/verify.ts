import { tokenFromVerifyUrl } from './mailpit.js';

export async function verifyEmailViaApi(origin: string, verifyUrl: string): Promise<void> {
  const csrfResponse = await fetch(`${origin}/api/v1/auth/csrf`);
  if (!csrfResponse.ok) {
    throw new Error(`CSRF issue failed: ${String(csrfResponse.status)}`);
  }
  const csrfBody = (await csrfResponse.json()) as { csrfToken: string };
  const cookie = csrfResponse.headers
    .getSetCookie()
    .map((item) => item.split(';', 1)[0])
    .join('; ');
  const verified = await fetch(`${origin}/api/v1/auth/verify-email`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      origin,
      referer: `${origin}/verify-email`,
      'x-csrf-token': csrfBody.csrfToken,
      cookie,
    },
    body: JSON.stringify({ token: tokenFromVerifyUrl(verifyUrl) }),
  });
  if (!verified.ok) {
    throw new Error(`verify-email failed: ${String(verified.status)} ${await verified.text()}`);
  }
}
