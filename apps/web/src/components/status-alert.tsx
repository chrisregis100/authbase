'use client';

import { Alert } from '@heroui/react';
import type { ReactNode } from 'react';

interface StatusAlertProps {
  status?: 'default' | 'accent' | 'success' | 'warning' | 'danger';
  title?: string;
  children: ReactNode;
}

export function StatusAlert({ status = 'default', title, children }: StatusAlertProps) {
  return (
    <Alert status={status} role={status === 'danger' ? 'alert' : undefined}>
      <Alert.Indicator />
      <Alert.Content>
        {title ? <Alert.Title>{title}</Alert.Title> : null}
        <Alert.Description>{children}</Alert.Description>
      </Alert.Content>
    </Alert>
  );
}

interface ErrorBannerProps {
  title?: string;
  children: ReactNode;
  requestId?: string;
}

export function ErrorBanner({
  title = 'Une erreur est survenue',
  children,
  requestId,
}: ErrorBannerProps) {
  return (
    <StatusAlert status="danger" title={title}>
      <div>{children}</div>
      {requestId ? (
        <p className="mt-2 font-mono text-xs">
          Identifiant de requête&nbsp;: <span>{requestId}</span>
        </p>
      ) : null}
    </StatusAlert>
  );
}
