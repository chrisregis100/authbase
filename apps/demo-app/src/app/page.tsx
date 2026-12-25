import { cookies } from 'next/headers';
import Link from 'next/link';

import { getServerSession } from '@authbase/sdk/next';

import { loadEnv } from '@/config/env';

export const dynamic = 'force-dynamic';

const ERROR_MESSAGES: Record<string, string> = {
  login_required: 'SSO silencieux impossible : aucune session AuthBase active (login_required).',
  consent_required: 'Un consentement explicite est requis pour cette application.',
  access_denied: 'La demande de connexion a été refusée.',
  invalid_grant: 'Le rafraîchissement des jetons a échoué. Reconnectez-vous.',
  callback_failed: 'Le retour AuthBase n’a pas pu être validé.',
  cross_site_refresh: 'Le rafraîchissement des jetons a été refusé.',
};

export default async function HomePage({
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
  const error = params.error;
  const errorMessage =
    error === undefined ? undefined : (ERROR_MESSAGES[error] ?? `Erreur OIDC : ${error}`);
  const buttonClass =
    env.themeColor === 'emerald'
      ? 'bg-emerald-600 hover:bg-emerald-700'
      : 'bg-blue-600 hover:bg-blue-700';

  return (
    <section className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
      <h1 className="text-2xl font-semibold">{env.appName}</h1>
      <p className="mt-2 text-sm text-slate-600">
        Client OIDC <code>{env.clientId}</code> — jetons uniquement en cookie HttpOnly, jamais en
        localStorage.
      </p>
      {errorMessage !== undefined ? (
        <p className="mt-4 rounded-md border border-amber-200 bg-amber-50 px-3 py-2 text-sm text-amber-900">
          {errorMessage}
        </p>
      ) : null}
      <div className="mt-6 flex flex-col gap-3 sm:flex-row">
        {session === null ? (
          <>
            <a
              className={`inline-flex items-center justify-center rounded-md px-4 py-2 text-sm font-medium text-white ${buttonClass}`}
              href="/api/auth/login?returnTo=/dashboard"
            >
              Se connecter avec AuthBase
            </a>
            <a
              className="inline-flex items-center justify-center rounded-md border border-slate-300 px-4 py-2 text-sm font-medium text-slate-800 hover:bg-slate-50"
              href="/api/auth/login?prompt=none&returnTo=/dashboard"
            >
              Tester le SSO silencieux (prompt=none)
            </a>
          </>
        ) : (
          <>
            <Link
              className={`inline-flex items-center justify-center rounded-md px-4 py-2 text-sm font-medium text-white ${buttonClass}`}
              href="/dashboard"
            >
              Ouvrir le dashboard
            </Link>
            <a
              className="inline-flex items-center justify-center rounded-md border border-slate-300 px-4 py-2 text-sm font-medium text-slate-800 hover:bg-slate-50"
              href="/api/auth/logout"
            >
              Se déconnecter
            </a>
          </>
        )}
      </div>
    </section>
  );
}
