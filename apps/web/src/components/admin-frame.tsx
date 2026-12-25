'use client';

import { GetSessionResponseSchema, type SessionUser } from '@authbase/contracts';
import { Button, Spinner } from '@authbase/ui';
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

import { apiGet, apiPost, refreshCsrfToken } from '@/lib/api-client';
import { loginHref } from '@/lib/safe-redirect';

interface AdminContextValue {
  readonly user: SessionUser;
}

const AdminContext = createContext<AdminContextValue | undefined>(undefined);

export function useAdmin(): AdminContextValue {
  const value = useContext(AdminContext);
  if (value === undefined) {
    throw new Error('useAdmin must be used within AdminFrame');
  }
  return value;
}

const ADMIN_LINKS = [
  { href: '/admin/clients', label: 'Clients' },
  { href: '/admin/audit-logs', label: 'Journal d’audit' },
] as const;

export function AdminFrame({ children }: { children: ReactNode }) {
  const pathname = usePathname();
  const [user, setUser] = useState<SessionUser | undefined>();
  const [isForbidden, setIsForbidden] = useState(false);
  const [isLoading, setIsLoading] = useState(true);

  const reload = useCallback(async () => {
    const session = await apiGet('/api/v1/auth/session', (value) =>
      GetSessionResponseSchema.parse(value),
    );
    if (!session.ok || !session.data.authenticated) {
      window.location.assign(loginHref(pathname));
      return;
    }
    if (session.data.user.role !== 'admin') {
      setIsForbidden(true);
      setUser(session.data.user);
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

  const context = useMemo(() => (user === undefined ? undefined : { user }), [user]);

  if (isLoading || user === undefined || context === undefined) {
    return (
      <main className="flex min-h-screen items-center justify-center px-4">
        <Spinner label="Chargement de l’administration" />
      </main>
    );
  }

  if (isForbidden) {
    return (
      <main className="mx-auto flex min-h-screen max-w-lg flex-col justify-center gap-4 px-4">
        <h1 className="text-lg font-semibold">Accès refusé</h1>
        <p className="text-sm text-muted-foreground">
          Cette console est réservée aux administrateurs AuthBase.
        </p>
        <Button asChild variant="outline">
          <Link href="/account/profile">Retour au compte</Link>
        </Button>
      </main>
    );
  }

  return (
    <AdminContext.Provider value={context}>
      <div className="min-h-screen bg-background">
        <header className="border-b border-border">
          <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-3 px-4 py-4">
            <div>
              <p className="text-sm font-medium tracking-wide text-muted-foreground">AuthBase</p>
              <h1 className="text-lg font-semibold">Administration</h1>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Button asChild variant="outline" size="sm">
                <Link href="/account/profile">Compte</Link>
              </Button>
              <Button type="button" variant="outline" size="sm" onClick={() => void handleLogout()}>
                Déconnexion
              </Button>
            </div>
          </div>
        </header>
        <div className="mx-auto flex max-w-6xl flex-col gap-6 px-4 py-6 md:flex-row">
          <nav
            aria-label="Administration"
            className="flex gap-2 overflow-x-auto md:w-56 md:flex-col"
          >
            {ADMIN_LINKS.map((link) => {
              const isActive = pathname === link.href || pathname.startsWith(`${link.href}/`);
              return (
                <Link
                  key={link.href}
                  href={link.href}
                  className={
                    isActive
                      ? 'rounded-md bg-secondary px-3 py-2 text-sm font-medium'
                      : 'rounded-md px-3 py-2 text-sm text-muted-foreground hover:bg-secondary'
                  }
                  aria-current={isActive ? 'page' : undefined}
                >
                  {link.label}
                </Link>
              );
            })}
          </nav>
          <main className="min-w-0 flex-1">{children}</main>
        </div>
      </div>
    </AdminContext.Provider>
  );
}
