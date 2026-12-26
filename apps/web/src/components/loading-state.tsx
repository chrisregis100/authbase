'use client';

import { Spinner } from '@heroui/react';

interface LoadingStateProps {
  label: string;
}

export function LoadingState({ label }: LoadingStateProps) {
  return (
    <div className="flex items-center gap-3 text-muted" role="status" aria-live="polite">
      <Spinner size="sm" />
      <span className="text-sm">{label}</span>
    </div>
  );
}
