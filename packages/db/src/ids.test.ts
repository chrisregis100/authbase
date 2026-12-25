import { describe, expect, it } from 'vitest';

import { newId } from './ids.js';

const UUID_V7 = /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

describe('newId', () => {
  it('returns a lowercase UUID version 7', () => {
    expect(newId()).toMatch(UUID_V7);
  });

  it('embeds the current time in its first 48 bits', () => {
    const before = Date.now();
    const id = newId();
    const after = Date.now();

    const timestamp = Number.parseInt(id.replaceAll('-', '').slice(0, 12), 16);
    expect(timestamp).toBeGreaterThanOrEqual(before);
    expect(timestamp).toBeLessThanOrEqual(after);
  });

  it('returns unique identifiers that sort in creation order, even within one millisecond', () => {
    const ids = Array.from({ length: 20_000 }, () => newId());

    expect(new Set(ids).size).toBe(ids.length);
    expect(ids.toSorted()).toEqual(ids);
  });
});
