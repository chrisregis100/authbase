'use client';

import { Button, FormField, Input } from '@authbase/ui';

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
    <fieldset className="flex flex-col gap-3">
      <legend className="text-sm font-medium">
        {label}
        {required ? <span className="sr-only"> (obligatoire)</span> : null}
      </legend>
      {hint ? <p className="text-sm text-muted-foreground">{hint}</p> : null}
      {rows.map((value, index) => {
        const error = value.trim().length === 0 ? undefined : redirectUriError(value);
        const fieldId = `${id}-${String(index)}`;
        return (
          <div key={fieldId} className="flex flex-col gap-2 sm:flex-row sm:items-start">
            <FormField
              id={fieldId}
              label={`${label} ${String(index + 1)}`}
              error={error}
              required={required}
            >
              <Input
                id={fieldId}
                value={value}
                autoComplete="off"
                spellCheck={false}
                onChange={(event) => {
                  handleChange(index, event.target.value);
                }}
              />
            </FormField>
            <Button
              type="button"
              variant="outline"
              className="sm:mt-7"
              onClick={() => {
                handleRemove(index);
              }}
            >
              Retirer
            </Button>
          </div>
        );
      })}
      <Button type="button" variant="outline" className="self-start" onClick={handleAdd}>
        Ajouter une URI
      </Button>
    </fieldset>
  );
}
