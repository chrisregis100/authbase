import type { ReactNode } from 'react';

import { buttonVariants, cn } from '@heroui/react';

interface ActionLinkProps {
  readonly href: string;
  readonly children: ReactNode;
  readonly variant?: 'primary' | 'secondary' | 'tertiary' | 'outline' | 'ghost' | 'danger';
  readonly className?: string;
}

export function ActionLink({ href, children, variant = 'primary', className }: ActionLinkProps) {
  return (
    <a
      className={cn(
        buttonVariants({ variant, size: 'md' }),
        'inline-flex w-full items-center justify-center no-underline sm:w-auto',
        className,
      )}
      href={href}
    >
      {children}
    </a>
  );
}
