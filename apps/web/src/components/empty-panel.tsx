'use client';

import { EmptyState } from '@heroui/react';

interface EmptyPanelProps {
  title: string;
  description: string;
}

export function EmptyPanel({ title, description }: EmptyPanelProps) {
  return (
    <EmptyState className="flex flex-col items-center rounded-2xl border border-dashed border-border px-6 py-10 text-center">
      <h2 className="text-base font-semibold">{title}</h2>
      <p className="mt-2 max-w-md text-sm text-muted">{description}</p>
    </EmptyState>
  );
}
