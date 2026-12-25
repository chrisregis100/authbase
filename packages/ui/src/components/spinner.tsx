import type { ComponentProps } from 'react';

import { cn } from '../lib/cn.js';

export interface SpinnerProps extends ComponentProps<'div'> {
  label?: string;
}

export function Spinner({ className, label = 'Chargement', ...props }: SpinnerProps) {
  return (
    <div
      data-slot="spinner"
      role="status"
      aria-live="polite"
      className={cn('inline-flex items-center gap-2 text-muted-foreground', className)}
      {...props}
    >
      <span
        aria-hidden="true"
        className="size-4 animate-spin rounded-full border-2 border-current border-t-transparent"
      />
      <span className="sr-only">{label}</span>
    </div>
  );
}
