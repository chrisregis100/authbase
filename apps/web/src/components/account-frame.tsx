'use client';

import { GetSessionResponseSchema, type SessionUser } from '@authbase/contracts';
import { Button } from '@heroui/react';
import Link from 'next/link';
import { usePathname } from 'next/navigation';
import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from 'react';

import { ButtonLink } from '@/components/button-link';
import { LoadingState } from '@/components/loading-state';
import { StatusAlert } from '@/components/status-alert';
import { apiGet, apiPost, refreshCsrfToken } from '@/lib/api-client';
import { loginHref } from '@/lib/safe-redirect';
import { RESEND_VERIFICATION_ACCEPTED_MESSAGE } from '@/lib/messages';

interface AccountContextValue {
  readonly user: SessionUser;
  readonly reload: () => Promise<void>;
}

const AccountContext = createContext<AccountContextValue | undefined>(undefined);

export function useAccount(): AccountContextValue {
  const value = useContext(AccountContext);
  if (value === undefined) {
    throw new Error('useAccount must be used within AccountFrame');
  }
  return value;
}

const ACCOUNT_LINKS = [
  { href: '/account/profile', label: 'Profil' },
  { href: '/account/sessions', label: 'Sessions actives' },
  { href: '/account/apps', label: 'Applications autorisées' },
  { href: '/account/security', label: 'Sécurité' },
] as const;

export function AccountFrame({ children }: { children: ReactNode }) {
  const pathname = usePathname();
  const [user, setUser] = useState<SessionUser | undefined>();
  const [isLoading, setIsLoading] = useState(true);
  const [resendMessage, setResendMessage] = useState<string | undefined>();

  const reload = useCallback(async () => {
    const session = await apiGet('/api/v1/auth/session', (value) =>
      GetSessionResponseSchema.parse(value),
    );
    if (!session.ok || !session.data.authenticated) {
      window.location.assign(loginHref(pathname));
      return;
    }
    setUser(session.data.user);
  }, [pathname]);

  useEffect(() => {
    let cancelled = false;
    async function load(): Promise<void> {
      await reload();
      if (!cancelled) {
        setIsLoading(false);
      }
    }
    void load();
    return () => {
      cancelled = true;
    };
  }, [reload]);

  const handleLogout = async () => {
    await apiPost('/api/v1/auth/logout', {}, () => undefined);
    await refreshCsrfToken().catch(() => undefined);
    window.location.assign('/login');
  };

  const handleResend = async () => {
    if (user === undefined) {
      return;
    }
    const result = await apiPost(
      '/api/v1/auth/resend-verification',
      { email: user.email },
      () => undefined,
    );
    if (result.ok) {
      setResendMessage(RESEND_VERIFICATION_ACCEPTED_MESSAGE);
    }
  };

  const context = useMemo(
    () => (user === undefined ? undefined : { user, reload }),
    [reload, user],
  );

  if (isLoading || user === undefined || context === undefined) {
    return (
      <main className="flex min-h-screen items-center justify-center px-4">
        <LoadingState label="Chargement du compte" />
      </main>
    );
  }

  return (
    <AccountContext.Provider value={context}>
      <div className="min-h-screen bg-background">
        <header className="border-b border-border bg-surface/80 backdrop-blur">
          <div className="mx-auto flex max-w-5xl flex-wrap items-center justify-between gap-3 px-4 py-4">
            <div>
              <p className="text-xs font-semibold tracking-[0.22em] text-muted uppercase">
                AuthBase
              </p>
              <h1 className="text-lg font-semibold">Compte</h1>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              {user.role === 'admin' ? (
                <ButtonLink href="/admin/clients" variant="outline" size="sm">
                  Administration
                </ButtonLink>
              ) : null}
              <Button type="button" variant="outline" size="sm" onPress={() => void handleLogout()}>
                Déconnexion
              </Button>
            </div>
          </div>
        </header>
        <div className="mx-auto flex max-w-5xl flex-col gap-6 px-4 py-6 md:flex-row">
          <nav aria-label="Compte" className="flex gap-2 overflow-x-auto md:w-56 md:flex-col">
            {ACCOUNT_LINKS.map((link) => {
              const isActive = pathname === link.href;
              return (
                <Link
                  key={link.href}
                  href={link.href}
                  className={
                    isActive
                      ? 'rounded-xl bg-accent/10 px-3 py-2 text-sm font-medium text-accent'
                      : 'rounded-xl px-3 py-2 text-sm text-muted hover:bg-default'
                  }
                  aria-current={isActive ? 'page' : undefined}
                >
                  {link.label}
                </Link>
              );
            })}
          </nav>
          <main className="min-w-0 flex-1">
            {user.emailVerified ? null : (
              <StatusAlert status="warning">
                Votre adresse email n’est pas encore vérifiée.{' '}
                <button
                  type="button"
                  className="underline underline-offset-4"
                  onClick={() => void handleResend()}
                >
                  Renvoyer l’email de vérification
                </button>
                {resendMessage ? ` ${resendMessage}` : null}
              </StatusAlert>
            )}
            <div className={user.emailVerified ? undefined : 'mt-4'}>{children}</div>
          </main>
        </div>
      </div>
    </AccountContext.Provider>
  );
}
