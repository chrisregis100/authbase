import { cpSync, mkdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const packageRoot = join(dirname(fileURLToPath(import.meta.url)), '..');
const from = join(packageRoot, 'src/styles');
const to = join(packageRoot, 'dist/styles');

mkdirSync(to, { recursive: true });
cpSync(from, to, { recursive: true });
