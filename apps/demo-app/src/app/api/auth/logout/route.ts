import { getAuthRuntime } from '@/lib/auth';

export async function GET(request: Request): Promise<Response> {
  return getAuthRuntime().handlers.logout(request);
}

export async function POST(request: Request): Promise<Response> {
  return getAuthRuntime().handlers.logout(request);
}
