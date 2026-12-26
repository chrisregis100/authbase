'use client';

import { Button, InputGroup, Label, TextField } from '@heroui/react';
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
    <TextField
      className="w-full"
      fullWidth
      name={name}
      type={isVisible ? 'text' : 'password'}
      value={value}
      isRequired={required}
      isInvalid={error !== undefined}
      onChange={onChange}
    >
      <Label htmlFor={id}>{label}</Label>
      <InputGroup fullWidth>
        <InputGroup.Input
          id={id}
          autoComplete={autoComplete}
          type={isVisible ? 'text' : 'password'}
        />
        <InputGroup.Suffix className="pe-0">
          <Button
            type="button"
            variant="ghost"
            size="sm"
            aria-pressed={isVisible}
            aria-label={isVisible ? 'Masquer le mot de passe' : 'Afficher le mot de passe'}
            onPress={handleToggle}
          >
            {isVisible ? 'Masquer' : 'Afficher'}
          </Button>
        </InputGroup.Suffix>
      </InputGroup>
      {error ? (
        <p id={`${id}-error`} role="alert" className="text-sm text-danger">
          {error}
        </p>
      ) : null}
    </TextField>
  );
}
