import type { Metadata } from 'next';
import type { ReactNode } from 'react';

import { AppShell } from '@/components/app-shell';
import { Providers } from '@/components/providers';
import { loadEnv } from '@/config/env';
import { instanceFromEnv } from '@/lib/instance';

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
  const instance = instanceFromEnv(env);

  return (
    <html className="light" data-instance={instance.kind} data-theme="light" lang="fr">
      <body className="bg-background text-foreground antialiased">
        <Providers>
          <AppShell>{children}</AppShell>
        </Providers>
      </body>
    </html>
  );
}
