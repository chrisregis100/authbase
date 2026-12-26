'use client';

import { Button } from '@heroui/react';

import { FormField } from '@/components/form-field';
import { redirectUriError } from '@/lib/redirect-uri';

interface UriListFieldProps {
  id: string;
  label: string;
  values: string[];
  required?: boolean;
  hint?: string;
  onChange: (values: string[]) => void;
}

export function UriListField({
  id,
  label,
  values,
  required = false,
  hint,
  onChange,
}: UriListFieldProps) {
  const rows = values.length === 0 ? [''] : values;

  const handleChange = (index: number, value: string) => {
    const next = [...rows];
    next[index] = value;
    onChange(next);
  };

  const handleAdd = () => {
    onChange([...rows, '']);
  };

  const handleRemove = (index: number) => {
    const next = rows.filter((_, current) => current !== index);
    onChange(next.length === 0 ? [''] : next);
  };

  return (
    <fieldset className="flex flex-col gap-4">
      <legend className="mb-1 text-sm font-medium">
        {label}
        {required ? <span className="sr-only"> (obligatoire)</span> : null}
      </legend>
      {hint ? <p className="text-sm text-muted">{hint}</p> : null}
      {rows.map((value, index) => {
        const error = value.trim().length === 0 ? undefined : redirectUriError(value);
        const fieldId = `${id}-${String(index)}`;
        return (
          <div key={fieldId} className="flex flex-col gap-2 sm:flex-row sm:items-start">
            <FormField
              id={fieldId}
              label={`${label} ${String(index + 1)}`}
              value={value}
              autoComplete="off"
              spellCheck={false}
              error={error}
              required={required}
              onChange={(next) => {
                handleChange(index, next);
              }}
            />
            <Button
              type="button"
              variant="outline"
              className="sm:mt-7"
              onPress={() => {
                handleRemove(index);
              }}
            >
              Retirer
            </Button>
          </div>
        );
      })}
      <Button type="button" variant="outline" className="self-start" onPress={handleAdd}>
        Ajouter une URI
      </Button>
    </fieldset>
  );
}
