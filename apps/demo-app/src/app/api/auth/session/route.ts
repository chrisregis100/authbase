import { getAuthRuntime } from '@/lib/auth';

export async function GET(request: Request): Promise<Response> {
  return getAuthRuntime().handlers.session(request);
}
