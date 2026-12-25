import { fileURLToPath } from 'node:url';

import { ESLint } from 'eslint';
import { describe, expect, it } from 'vitest';

const consumerDir = fileURLToPath(new URL('./fixtures/consumer', import.meta.url));

async function lintConsumerFile(file: string): Promise<string[]> {
  const eslint = new ESLint({ cwd: consumerDir });
  const results = await eslint.lintFiles([file]);
  return results.flatMap((result) => result.messages.map((message) => message.ruleId ?? 'fatal'));
}

describe('shared ESLint config consumed by a workspace package', () => {
  it('accepts idiomatic strict TypeScript', async () => {
    await expect(lintConsumerFile('src/clean.ts')).resolves.toEqual([]);
  });

  it('rejects enums, floating promises and explicit any', async () => {
    const ruleIds = await lintConsumerFile('src/violations.ts');

    expect(ruleIds).toContain('no-restricted-syntax');
    expect(ruleIds).toContain('@typescript-eslint/no-floating-promises');
    expect(ruleIds).toContain('@typescript-eslint/no-explicit-any');
  });
});
