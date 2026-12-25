import { cookies } from 'next/headers';
import { redirect } from 'next/navigation';

import { getServerSession } from '@authbase/sdk/next';

import { loadEnv } from '@/config/env';
import { getAuthRuntime } from '@/lib/auth';

export const dynamic = 'force-dynamic';

export default async function DashboardPage({
  searchParams,
}: {
  searchParams: Promise<{ error?: string }>;
}) {
  const env = loadEnv();
  const params = await searchParams;
  const session = await getServerSession({
    sessionSecret: env.sessionSecret,
    cookiePrefix: env.cookiePrefix,
    cookies: await cookies(),
  });
  if (session === null) {
    redirect('/api/auth/login?returnTo=/dashboard');
  }

  const { client } = getAuthRuntime();
  let accessExp = session.tokens.expiresAt;
  try {
    const access = await client.verifyAccessToken(session.tokens.accessToken);
    accessExp = access.exp;
  } catch {
    // Access token may already be expired; the refresh button remains available.
  }
  let userInfo: {
    name?: string;
    email?: string;
    emailVerified?: boolean;
  } = {
    name: session.user.name,
    email: session.user.email,
    emailVerified: session.user.emailVerified,
  };
  try {
    userInfo = await client.fetchUserInfo(session.tokens.accessToken);
  } catch {
    // Keep ID-token claims when userinfo is unavailable (expired access token).
  }
  const buttonClass =
    env.themeColor === 'emerald'
      ? 'bg-emerald-600 hover:bg-emerald-700'
      : 'bg-blue-600 hover:bg-blue-700';

  const rows: Array<[string, string]> = [
    ['sub', session.user.sub],
    ['name', userInfo.name ?? session.user.name ?? '—'],
    ['email', userInfo.email ?? session.user.email ?? '—'],
    ['emailVerified', String(userInfo.emailVerified ?? session.user.emailVerified ?? false)],
    ['sid', session.user.sid],
    ['amr', (session.user.amr ?? []).join(', ') || '—'],
    ['exp', String(accessExp)],
  ];

  return (
    <section className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
      <h1 className="text-2xl font-semibold">Dashboard</h1>
      <p className="mt-2 text-sm text-slate-600">
        Claims vérifiés côté serveur via <code>@authbase/sdk</code>.
      </p>
      {params.error === 'refresh_unavailable' ? (
        <p className="mt-4 rounded-md border border-amber-200 bg-amber-50 px-3 py-2 text-sm text-amber-900">
          Le rafraîchissement des jetons est temporairement indisponible. La session locale est
          conservée.
        </p>
      ) : null}
      <dl className="mt-6 divide-y divide-slate-100">
        {rows.map(([label, value]) => (
          <div key={label} className="grid grid-cols-3 gap-3 py-2 text-sm">
            <dt className="font-medium text-slate-500">{label}</dt>
            <dd className="col-span-2 break-all font-mono text-slate-900">{value}</dd>
          </div>
        ))}
      </dl>
      <div className="mt-6 flex flex-col gap-3 sm:flex-row">
        <form action="/api/auth/refresh" method="post">
          <button
            className={`inline-flex items-center justify-center rounded-md px-4 py-2 text-sm font-medium text-white ${buttonClass}`}
            type="submit"
          >
            Rafraîchir les jetons
          </button>
        </form>
        <a
          className="inline-flex items-center justify-center rounded-md border border-slate-300 px-4 py-2 text-sm font-medium text-slate-800 hover:bg-slate-50"
          href={`${env.issuer}/account`}
        >
          Portail /account
        </a>
        <a
          className="inline-flex items-center justify-center rounded-md border border-slate-300 px-4 py-2 text-sm font-medium text-slate-800 hover:bg-slate-50"
          href="/api/auth/logout"
        >
          Se déconnecter
        </a>
      </div>
    </section>
  );
}
