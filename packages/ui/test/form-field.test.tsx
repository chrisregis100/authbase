import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';

import { FormField } from '../src/components/form-field.js';
import { Input } from '../src/components/input.js';
import { Label } from '../src/components/label.js';

describe('form primitives', () => {
  it('associates a label with its control', () => {
    render(
      <>
        <Label htmlFor="email">Adresse email</Label>
        <Input id="email" />
      </>,
    );

    expect(screen.getByLabelText('Adresse email')).toHaveAttribute('id', 'email');
  });

  it('wires hint, error, required and invalid state on the field', () => {
    render(
      <FormField
        id="password"
        label="Mot de passe"
        hint="12 caractères minimum"
        error="Le mot de passe est trop court"
        required
      >
        <Input type="password" />
      </FormField>,
    );

    const input = screen.getByLabelText(/Mot de passe/);
    expect(input).toHaveAttribute('aria-invalid', 'true');
    expect(input).toHaveAttribute('aria-required', 'true');
    expect(input).toHaveAttribute('aria-describedby', 'password-hint password-error');
    expect(screen.getByRole('alert')).toHaveTextContent('Le mot de passe est trop court');
  });
});
