import type { ComponentProps } from 'react';

import { cn } from '../lib/cn.js';

export interface SkeletonProps extends ComponentProps<'div'> {
  label?: string;
}

export function Skeleton({ className, label = 'Chargement', ...props }: SkeletonProps) {
  return (
    <div
      data-slot="skeleton"
      role="status"
      aria-live="polite"
      aria-busy="true"
      className={cn('animate-pulse rounded-md bg-muted', className)}
      {...props}
    >
      <span className="sr-only">{label}</span>
    </div>
  );
}
