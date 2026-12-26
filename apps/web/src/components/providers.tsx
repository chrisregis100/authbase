'use client';

import { I18nProvider, RouterProvider } from '@heroui/react';
import { useRouter } from 'next/navigation';
import type { ReactNode } from 'react';

interface ProvidersProps {
  children: ReactNode;
}

export function Providers({ children }: ProvidersProps) {
  const router = useRouter();

  return (
    <I18nProvider locale="fr-FR">
      <RouterProvider
        navigate={(href) => {
          router.push(href);
        }}
      >
        {children}
      </RouterProvider>
    </I18nProvider>
  );
}
