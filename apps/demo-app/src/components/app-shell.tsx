import type { ReactNode } from 'react';

import { Chip, Separator } from '@heroui/react';

import { loadEnv } from '@/config/env';
import { instanceFromEnv } from '@/lib/instance';

export function AppShell({ children }: { children: ReactNode }) {
  const env = loadEnv();
  const instance = instanceFromEnv(env);

  return (
    <div className="flex min-h-screen flex-col bg-background text-foreground">
      <a
        className="sr-only focus:not-sr-only focus:absolute focus:left-4 focus:top-4 focus:z-50 focus:rounded-md focus:bg-surface focus:px-3 focus:py-2"
        href="#contenu"
      >
        Aller au contenu
      </a>
      <div aria-hidden="true" className="h-1.5 w-full bg-accent" />
      <header className="border-b border-border/70 bg-surface/80 backdrop-blur">
        <div className="mx-auto flex w-full max-w-5xl flex-col gap-3 px-4 py-4 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex min-w-0 items-center gap-3">
            <span
              aria-hidden="true"
              className="flex size-10 shrink-0 items-center justify-center rounded-xl bg-accent text-sm font-semibold text-accent-foreground"
            >
              {env.themeColor === 'emerald' ? 'D2' : 'D1'}
            </span>
            <div className="min-w-0">
              <p className="text-sm font-semibold tracking-tight">{env.appName}</p>
              <p className="text-xs text-muted">{instance.roleDescription}</p>
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Chip color="accent" size="sm" variant="soft">
              {instance.roleLabel}
            </Chip>
            <Chip size="sm" variant="secondary">
              {env.clientId}
            </Chip>
            <Chip size="sm" variant="tertiary">
              :{env.port}
            </Chip>
          </div>
        </div>
      </header>
      <main className="mx-auto flex w-full max-w-5xl flex-1 flex-col px-4 py-8" id="contenu">
        {children}
      </main>
      <footer className="border-t border-border/70 bg-surface/60">
        <div className="mx-auto flex w-full max-w-5xl flex-col gap-2 px-4 py-4 text-xs text-muted sm:flex-row sm:items-center sm:justify-between">
          <p>Jetons uniquement en cookie HttpOnly, jamais en localStorage.</p>
          <Separator className="sm:hidden" />
          <p>
            Client OIDC <span className="font-mono text-foreground">{env.clientId}</span>
          </p>
        </div>
      </footer>
    </div>
  );
}
