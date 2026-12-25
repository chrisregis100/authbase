import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';

import { SecretOnceDialog } from '../src/components/secret-once-dialog.js';

describe('SecretOnceDialog', () => {
  it('shows the secret once and warns that it will not be displayed again', async () => {
    const onClose = vi.fn();
    const user = userEvent.setup();
    const { rerender } = render(
      <SecretOnceDialog
        open
        clientId="ab_cli_exampleclientid0001"
        clientSecret="one-time-secret-value"
        onClose={onClose}
      />,
    );

    expect(screen.getByText('one-time-secret-value')).toBeInTheDocument();
    expect(
      screen.getByText(/Ce secret ne sera plus jamais affiché après fermeture/),
    ).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'J’ai copié le secret' }));
    expect(onClose).toHaveBeenCalledTimes(1);

    rerender(
      <SecretOnceDialog
        open={false}
        clientId="ab_cli_exampleclientid0001"
        clientSecret="one-time-secret-value"
        onClose={onClose}
      />,
    );
    expect(screen.queryByText('one-time-secret-value')).not.toBeInTheDocument();
  });
});
