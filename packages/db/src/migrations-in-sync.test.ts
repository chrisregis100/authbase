import { readFile } from 'node:fs/promises';

import { generateDrizzleJson, generateMigration } from 'drizzle-kit/api';
import { describe, expect, it } from 'vitest';

import * as schema from './schema/index.js';

interface Journal {
  entries: { idx: number; tag: string }[];
}

// Returns `unknown`: drizzle-kit/api types its snapshots with zod, which this
// package does not install, so there is no usable snapshot type to cast to.
async function readJson(path: string): Promise<unknown> {
  return JSON.parse(await readFile(new URL(`../drizzle/${path}`, import.meta.url), 'utf8'));
}

describe('drizzle/ migrations', () => {
  it('are in sync with src/schema: run `pnpm db:generate` after a schema change', async () => {
    const journal = (await readJson('meta/_journal.json')) as Journal;
    const latest = journal.entries.at(-1);
    if (latest === undefined) {
      throw new Error('The migration journal is empty');
    }
    const snapshotFile = `meta/${String(latest.idx).padStart(4, '0')}_snapshot.json`;
    const migrated = await readJson(snapshotFile);

    const pendingStatements = await generateMigration(migrated, generateDrizzleJson(schema));

    expect(pendingStatements).toEqual([]);
  });
});
