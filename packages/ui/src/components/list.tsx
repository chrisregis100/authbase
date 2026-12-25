import type { ComponentProps, ReactNode } from 'react';

import { cn } from '../lib/cn.js';

export function List({ className, ...props }: ComponentProps<'ul'>) {
  return (
    <ul
      data-slot="list"
      className={cn(
        'flex w-full flex-col divide-y divide-border rounded-lg border border-border',
        className,
      )}
      {...props}
    />
  );
}

export function ListItem({ className, ...props }: ComponentProps<'li'>) {
  return (
    <li
      data-slot="list-item"
      className={cn(
        'flex flex-col gap-2 p-4 sm:flex-row sm:items-center sm:justify-between',
        className,
      )}
      {...props}
    />
  );
}

export interface EmptyStateProps {
  title: string;
  description?: string;
  action?: ReactNode;
  className?: string;
}

export function EmptyState({ title, description, action, className }: EmptyStateProps) {
  return (
    <div
      data-slot="empty-state"
      className={cn(
        'flex flex-col items-center justify-center gap-3 rounded-lg border border-dashed border-border px-6 py-10 text-center',
        className,
      )}
    >
      <h2 className="text-base font-semibold text-foreground">{title}</h2>
      {description ? <p className="max-w-md text-sm text-muted-foreground">{description}</p> : null}
      {action}
    </div>
  );
}
