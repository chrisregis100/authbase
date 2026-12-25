'use client';

import { Button, FormField, Input } from '@authbase/ui';
import { useState } from 'react';

interface PasswordFieldProps {
  id: string;
  label: string;
  name: string;
  autoComplete: string;
  value: string;
  error?: string;
  required?: boolean;
  onChange: (value: string) => void;
}

export function PasswordField({
  id,
  label,
  name,
  autoComplete,
  value,
  error,
  required = true,
  onChange,
}: PasswordFieldProps) {
  const [isVisible, setIsVisible] = useState(false);

  const handleToggle = () => {
    setIsVisible((current) => !current);
  };

  return (
    <div className="flex flex-col gap-2">
      <FormField id={id} label={label} error={error} required={required}>
        <Input
          id={id}
          name={name}
          type={isVisible ? 'text' : 'password'}
          autoComplete={autoComplete}
          value={value}
          onChange={(event) => {
            onChange(event.target.value);
          }}
        />
      </FormField>
      <Button
        type="button"
        variant="outline"
        size="sm"
        className="self-start"
        aria-pressed={isVisible}
        aria-label={isVisible ? 'Masquer le mot de passe' : 'Afficher le mot de passe'}
        onClick={handleToggle}
      >
        {isVisible ? 'Masquer le mot de passe' : 'Afficher le mot de passe'}
      </Button>
    </div>
  );
}
