'use client';

import { Description, Input, Label, TextField } from '@heroui/react';
import type { HTMLInputTypeAttribute } from 'react';

interface FormFieldProps {
  id: string;
  label: string;
  name?: string;
  type?: HTMLInputTypeAttribute;
  value: string;
  autoComplete?: string;
  hint?: string;
  error?: string;
  required?: boolean;
  readOnly?: boolean;
  spellCheck?: boolean;
  onChange?: (value: string) => void;
}

export function FormField({
  id,
  label,
  name,
  type = 'text',
  value,
  autoComplete,
  hint,
  error,
  required = false,
  readOnly = false,
  spellCheck,
  onChange,
}: FormFieldProps) {
  const hintId = hint ? `${id}-hint` : undefined;
  const errorId = error ? `${id}-error` : undefined;

  return (
    <TextField
      className="w-full"
      fullWidth
      name={name}
      type={type}
      value={value}
      isRequired={required}
      isInvalid={error !== undefined}
      isReadOnly={readOnly}
      onChange={onChange}
    >
      <Label htmlFor={id}>{label}</Label>
      <Input
        id={id}
        autoComplete={autoComplete}
        spellCheck={spellCheck}
        aria-describedby={[hintId, errorId].filter(Boolean).join(' ') || undefined}
      />
      {hint ? <Description id={hintId}>{hint}</Description> : null}
      {error ? (
        <p id={errorId} role="alert" className="text-sm text-danger">
          {error}
        </p>
      ) : null}
    </TextField>
  );
}
