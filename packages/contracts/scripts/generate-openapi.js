import { readFile, writeFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';

import * as prettier from 'prettier';

import { buildOpenApiDocument } from '../dist/openapi/index.js';

const target = fileURLToPath(new URL('../openapi.json', import.meta.url));
const check = process.argv.includes('--check');

/** Runs the generator and fails on anything it would otherwise only print. */
function generate() {
  const diagnostics = [];
  const original = { warn: console.warn, error: console.error };
  console.warn = (...args) => diagnostics.push(args.map(String).join(' '));
  console.error = (...args) => diagnostics.push(args.map(String).join(' '));
  try {
    return { document: buildOpenApiDocument(), diagnostics };
  } finally {
    Object.assign(console, original);
  }
}

const { document, diagnostics } = generate();
if (diagnostics.length > 0) {
  console.error(`OpenAPI generation reported ${diagnostics.length} diagnostic(s):`);
  for (const diagnostic of diagnostics) {
    console.error(`- ${diagnostic}`);
  }
  process.exit(1);
}

const options = await prettier.resolveConfig(target);
const output = await prettier.format(JSON.stringify(document), { ...options, filepath: target });

if (check) {
  const current = await readFile(target, 'utf8').catch(() => '');
  if (current !== output) {
    console.error('openapi.json is out of date: run `pnpm --filter @authbase/contracts openapi`.');
    process.exit(1);
  }
  console.log('openapi.json is up to date.');
} else {
  await writeFile(target, output);
  const operations = Object.values(document.paths ?? {}).flatMap((item) => Object.keys(item));
  console.log(`Wrote ${target} (${operations.length} operations).`);
}
