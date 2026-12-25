import { getAuthRuntime } from '@/lib/auth';

export async function POST(request: Request): Promise<Response> {
  return getAuthRuntime().handlers.backchannelLogout(request);
}
