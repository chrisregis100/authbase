import type { Metadata } from 'next';
import type { ReactNode } from 'react';

import { Providers } from '@/components/providers';

import './globals.css';

export const dynamic = 'force-dynamic';

export const metadata: Metadata = {
  title: 'AuthBase',
  description: 'Connexion AuthBase',
};

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="fr" className="light" data-theme="light">
      <body className="min-h-screen bg-background text-foreground antialiased">
        <Providers>{children}</Providers>
      </body>
    </html>
  );
}
