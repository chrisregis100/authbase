import type { TestProject } from 'vitest/node';

import { runMigrations } from '../../src/index.js';

import { createTestDatabase } from './support/test-database.js';

declare module 'vitest' {
  export interface ProvidedContext {
    databaseUrl: string;
  }
}

export default async function setup(project: TestProject): Promise<() => Promise<void>> {
  const database = await createTestDatabase();
  try {
    await runMigrations(database.url);
  } catch (error) {
    await database.drop();
    throw error;
  }
  project.provide('databaseUrl', database.url);
  return database.drop;
}
