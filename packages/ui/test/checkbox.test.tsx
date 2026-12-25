import { render, screen } from '@testing-library/react';
import { userEvent } from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';

import { Checkbox } from '../src/components/checkbox.js';
import { Label } from '../src/components/label.js';

describe('Checkbox', () => {
  it('toggles from the keyboard and stays labelled', async () => {
    const user = userEvent.setup();

    render(
      <div>
        <Checkbox id="remember" />
        <Label htmlFor="remember">Rester connecté</Label>
      </div>,
    );

    const checkbox = screen.getByRole('checkbox', { name: 'Rester connecté' });
    expect(checkbox).toHaveAttribute('aria-checked', 'false');

    checkbox.focus();
    await user.keyboard(' ');
    expect(checkbox).toHaveAttribute('aria-checked', 'true');
  });

  it('exposes a mixed state without looking fully checked', () => {
    render(<Checkbox checked="indeterminate" aria-label="Tout sélectionner" />);

    const checkbox = screen.getByRole('checkbox', { name: 'Tout sélectionner' });
    expect(checkbox).toHaveAttribute('aria-checked', 'mixed');
    expect(checkbox).toHaveAttribute('data-state', 'indeterminate');
    expect(checkbox.querySelector('path[d="M3.5 8h9"]')).not.toBeNull();
  });
});
