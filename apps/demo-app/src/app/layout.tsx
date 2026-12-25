import type { Metadata } from 'next';
import type { ReactNode } from 'react';

import { loadEnv } from '@/config/env';

import './globals.css';

export const dynamic = 'force-dynamic';

export function generateMetadata(): Metadata {
  const env = loadEnv();
  return {
    title: env.appName,
    description: 'AuthBase relying-party demo application',
  };
}

export default function RootLayout({ children }: { children: ReactNode }) {
  const env = loadEnv();
  const accent = env.themeColor === 'emerald' ? 'border-emerald-600' : 'border-blue-600';

  return (
    <html lang="fr">
      <body>
        <div className={`border-t-4 ${accent}`}>
          <header className="mx-auto flex max-w-3xl items-center justify-between px-4 py-4">
            <p className="text-sm font-semibold tracking-wide uppercase">{env.appName}</p>
            <p className="text-xs text-slate-500">{env.clientId}</p>
          </header>
          <main className="mx-auto max-w-3xl px-4 pb-12">{children}</main>
        </div>
      </body>
    </html>
  );
}
