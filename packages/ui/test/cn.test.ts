import { describe, expect, it } from 'vitest';

import { cn } from '../src/lib/cn.js';

describe('cn', () => {
  it('merges conditional class names and resolves Tailwind conflicts', () => {
    expect(cn('px-2 py-1', undefined, 'px-4')).toBe('py-1 px-4');
  });
});
