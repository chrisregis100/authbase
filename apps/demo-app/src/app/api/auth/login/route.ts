import { getAuthRuntime, getSilentAuthRuntime } from '@/lib/auth';

export async function GET(request: Request): Promise<Response> {
  const prompt = new URL(request.url).searchParams.get('prompt');
  if (prompt === 'none') {
    return getSilentAuthRuntime().handlers.login(request);
  }
  return getAuthRuntime().handlers.login(request);
}
