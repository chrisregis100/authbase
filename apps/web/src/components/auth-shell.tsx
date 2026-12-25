import { Card, CardContent, CardDescription, CardHeader } from '@authbase/ui';
import type { ReactNode } from 'react';

interface AuthShellProps {
  title: string;
  description?: string;
  banner?: ReactNode;
  children: ReactNode;
}

export function AuthShell({ title, description, banner, children }: AuthShellProps) {
  return (
    <main className="flex min-h-screen flex-col items-center justify-center px-4 py-10">
      <div className="mb-6 text-center">
        <p className="text-sm font-medium tracking-wide text-muted-foreground">AuthBase</p>
      </div>
      <div className="flex w-full max-w-md flex-col gap-4">
        {banner}
        <Card>
          <CardHeader>
            <h1 className="leading-none font-semibold">{title}</h1>
            {description ? <CardDescription>{description}</CardDescription> : null}
          </CardHeader>
          <CardContent>{children}</CardContent>
        </Card>
      </div>
    </main>
  );
}
