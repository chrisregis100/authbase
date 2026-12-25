import { getAuthRuntime } from '@/lib/auth';
import { requestOrigin } from '@/lib/http';

export async function GET(request: Request): Promise<Response> {
  const url = new URL(request.url);
  const error = url.searchParams.get('error');
  if (error !== null && error !== '') {
    const home = new URL('/', requestOrigin(request));
    home.searchParams.set('error', error);
    return Response.redirect(home, 302);
  }
  return getAuthRuntime().handlers.callback(request);
}
