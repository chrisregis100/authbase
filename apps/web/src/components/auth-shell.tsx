import { Card } from '@heroui/react';
import type { ReactNode } from 'react';

interface AuthShellProps {
  title: string;
  description?: string;
  banner?: ReactNode;
  children: ReactNode;
}

export function AuthShell({ title, description, banner, children }: AuthShellProps) {
  return (
    <main className="relative flex min-h-screen flex-col items-center justify-center overflow-hidden px-4 py-10">
      <div
        aria-hidden="true"
        className="pointer-events-none absolute inset-0 bg-[radial-gradient(circle_at_top,_var(--accent)_0%,_transparent_42%)] opacity-15"
      />
      <div className="relative mb-8 text-center">
        <p className="text-xs font-semibold tracking-[0.22em] text-muted uppercase">AuthBase</p>
        <p className="mt-1 text-sm text-muted">Identité unique pour vos applications</p>
      </div>
      <div className="relative flex w-full max-w-md flex-col gap-4">
        {banner}
        <Card className="w-full">
          <Card.Header>
            <h1 className="text-xl font-semibold tracking-tight">{title}</h1>
            {description ? <Card.Description>{description}</Card.Description> : null}
          </Card.Header>
          <Card.Content>{children}</Card.Content>
        </Card>
      </div>
    </main>
  );
}
