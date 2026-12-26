'use client';

import type { ReactNode } from 'react';

import { I18nProvider } from '@heroui/react';

export function Providers({ children }: { children: ReactNode }) {
  return <I18nProvider locale="fr-FR">{children}</I18nProvider>;
}
