import { render, screen } from '@testing-library/react';
import { userEvent } from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';

import { ConfirmDialog } from '../src/components/dialog.js';

describe('ConfirmDialog', () => {
  it('exposes a labelled modal and restores cancel via Escape', async () => {
    const user = userEvent.setup();
    const onOpenChange = vi.fn();
    const onConfirm = vi.fn();

    render(
      <ConfirmDialog
        open
        onOpenChange={onOpenChange}
        title="Révoquer l'accès"
        description="L'application ne pourra plus renouveler les jetons."
        confirmLabel="Révoquer"
        confirmVariant="destructive"
        onConfirm={onConfirm}
      />,
    );

    expect(screen.getByRole('dialog', { name: "Révoquer l'accès" })).toBeInTheDocument();

    await user.keyboard('{Escape}');
    expect(onOpenChange).toHaveBeenCalledWith(false);
    expect(onConfirm).not.toHaveBeenCalled();
  });

  it('confirms from the primary action', async () => {
    const user = userEvent.setup();
    const onConfirm = vi.fn();

    render(
      <ConfirmDialog
        open
        onOpenChange={vi.fn()}
        title="Déconnecter la session"
        description="Cet appareil devra se reconnecter."
        onConfirm={onConfirm}
      />,
    );

    await user.click(screen.getByRole('button', { name: 'Confirmer' }));
    expect(onConfirm).toHaveBeenCalledTimes(1);
  });

  it('stays open while a confirm is pending', async () => {
    const user = userEvent.setup();
    const onOpenChange = vi.fn();

    render(
      <ConfirmDialog
        open
        isConfirming
        onOpenChange={onOpenChange}
        title="Révoquer l'accès"
        description="L'application ne pourra plus renouveler les jetons."
        onConfirm={vi.fn()}
      />,
    );

    await user.keyboard('{Escape}');
    expect(onOpenChange).not.toHaveBeenCalled();
    expect(screen.getByRole('dialog', { name: "Révoquer l'accès" })).toBeInTheDocument();
  });
});
