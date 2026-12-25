import { cloneElement, isValidElement, type ReactElement, type ReactNode } from 'react';

import { cn } from '../lib/cn.js';
import { Label } from './label.js';

interface FieldControlProps {
  id?: string;
  'aria-describedby'?: string;
  'aria-invalid'?: boolean | 'true' | 'false';
  'aria-required'?: boolean | 'true' | 'false';
}

export interface FormFieldProps {
  id: string;
  label: string;
  hint?: string;
  error?: string;
  required?: boolean;
  className?: string;
  children: ReactElement<FieldControlProps>;
}

function joinIds(...ids: Array<string | undefined>): string | undefined {
  const value = ids.filter((id): id is string => Boolean(id)).join(' ');
  return value.length > 0 ? value : undefined;
}

export function FormField({
  id,
  label,
  hint,
  error,
  required = false,
  className,
  children,
}: FormFieldProps) {
  const hintId = hint ? `${id}-hint` : undefined;
  const errorId = error ? `${id}-error` : undefined;
  const describedBy = joinIds(children.props['aria-describedby'], hintId, errorId);

  const control = isValidElement(children)
    ? cloneElement(children, {
        id,
        'aria-describedby': describedBy,
        'aria-invalid': error ? true : children.props['aria-invalid'],
        'aria-required': required ? true : children.props['aria-required'],
      })
    : children;

  return (
    <div data-slot="form-field" className={cn('flex w-full flex-col gap-2', className)}>
      <Label htmlFor={id}>
        {label}
        {required ? (
          <span aria-hidden="true" className="text-destructive">
            *
          </span>
        ) : null}
        {required ? <span className="sr-only"> (obligatoire)</span> : null}
      </Label>
      {control}
      {hint ? (
        <p id={hintId} className="text-sm text-muted-foreground">
          {hint}
        </p>
      ) : null}
      {error ? (
        <p id={errorId} role="alert" className="text-sm text-destructive">
          {error}
        </p>
      ) : null}
    </div>
  );
}

export interface FormFieldsetProps {
  legend: string;
  className?: string;
  children: ReactNode;
}

export function FormFieldset({ legend, className, children }: FormFieldsetProps) {
  return (
    <fieldset data-slot="form-fieldset" className={cn('flex flex-col gap-4', className)}>
      <legend className="text-base font-semibold text-foreground">{legend}</legend>
      {children}
    </fieldset>
  );
}
