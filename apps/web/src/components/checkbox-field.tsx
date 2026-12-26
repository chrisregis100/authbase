'use client';

import { Checkbox } from '@heroui/react';
import type { ReactNode } from 'react';

interface CheckboxFieldProps {
  id?: string;
  isSelected: boolean;
  isDisabled?: boolean;
  children: ReactNode;
  onChange: (isSelected: boolean) => void;
}

export function CheckboxField({
  id,
  isSelected,
  isDisabled = false,
  children,
  onChange,
}: CheckboxFieldProps) {
  return (
    <Checkbox id={id} isSelected={isSelected} isDisabled={isDisabled} onChange={onChange}>
      <Checkbox.Content>
        <Checkbox.Control>
          <Checkbox.Indicator />
        </Checkbox.Control>
        {children}
      </Checkbox.Content>
    </Checkbox>
  );
}
