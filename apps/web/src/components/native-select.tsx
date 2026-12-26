'use client';

import { Label } from '@heroui/react';
import type { ComponentProps, ReactNode } from 'react';

export function NativeSelect({ className, ...props }: ComponentProps<'select'>) {
  return (
    <select
      className={[
        'flex h-10 w-full min-w-0 rounded-field border border-field-border bg-field px-3 py-2 text-sm text-field-foreground shadow-field outline-none',
        'focus-visible:ring-2 focus-visible:ring-focus',
        'disabled:cursor-not-allowed disabled:opacity-50',
        className,
      ]
        .filter((value) => value !== undefined && value.length > 0)
        .join(' ')}
      {...props}
    />
  );
}

interface NativeFieldProps {
  id: string;
  label: string;
  children: ReactNode;
}

export function NativeField({ id, label, children }: NativeFieldProps) {
  return (
    <div className="flex w-full flex-col gap-1.5">
      <Label htmlFor={id}>{label}</Label>
      {children}
    </div>
  );
}
