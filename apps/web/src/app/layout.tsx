import type { Metadata } from 'next';
import type { ReactNode } from 'react';

import './globals.css';

export const dynamic = 'force-dynamic';

export const metadata: Metadata = {
  title: 'AuthBase',
  description: 'Connexion AuthBase',
};

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="fr">
      <body className="min-h-screen bg-background text-foreground antialiased">{children}</body>
    </html>
  );
}
