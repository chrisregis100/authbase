import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';

import { Alert, AlertDescription, AlertTitle, ErrorBanner } from '../src/components/alert.js';

describe('alerts', () => {
  it('announces an alert to assistive technologies', () => {
    render(
      <Alert>
        <AlertTitle>Vérifiez votre email</AlertTitle>
        <AlertDescription>Un lien de confirmation a été envoyé.</AlertDescription>
      </Alert>,
    );

    expect(screen.getByRole('alert')).toHaveTextContent('Vérifiez votre email');
  });

  it('shows a request id on server error banners', () => {
    render(
      <ErrorBanner requestId="req_123">Le service est temporairement indisponible.</ErrorBanner>,
    );

    expect(screen.getByRole('alert')).toHaveTextContent('req_123');
  });
});
