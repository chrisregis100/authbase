import { Alert } from '@heroui/react';

interface OidcAlertProps {
  readonly title: string;
  readonly message: string;
  readonly status?: 'warning' | 'danger' | 'accent';
}

export function OidcAlert({ title, message, status = 'warning' }: OidcAlertProps) {
  return (
    <Alert status={status} role="alert">
      <Alert.Indicator />
      <Alert.Content>
        <Alert.Title>{title}</Alert.Title>
        <Alert.Description>{message}</Alert.Description>
      </Alert.Content>
    </Alert>
  );
}
