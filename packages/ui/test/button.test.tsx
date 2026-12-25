import { render, screen } from '@testing-library/react';
import { userEvent } from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';

import { Button } from '../src/components/button.js';
import { buttonVariants } from '../src/components/button-variants.js';

describe('Button', () => {
  it('defaults to type button and exposes a visible name', async () => {
    const user = userEvent.setup();
    const onClick = vi.fn();

    render(<Button onClick={onClick}>Continuer</Button>);

    const button = screen.getByRole('button', { name: 'Continuer' });
    expect(button).toHaveAttribute('type', 'button');

    await user.click(button);
    expect(onClick).toHaveBeenCalledTimes(1);
  });

  it('does not fire when disabled', async () => {
    const user = userEvent.setup();
    const onClick = vi.fn();

    render(
      <Button disabled onClick={onClick}>
        Enregistrer
      </Button>,
    );

    await user.click(screen.getByRole('button', { name: 'Enregistrer' }));
    expect(onClick).not.toHaveBeenCalled();
  });

  it('builds variant classes from a server-safe helper', () => {
    expect(buttonVariants({ variant: 'outline', size: 'sm' })).toContain('border-input');
  });
});
