import { readdir, readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';

interface PackageManifest {
  dependencies?: Record<string, string>;
  peerDependencies?: Record<string, string>;
  peerDependenciesMeta?: Record<string, { optional?: boolean }>;
  sideEffects?: boolean;
  exports: Record<string, unknown>;
}

const root = new URL('../', import.meta.url);
const IMPORT = /(?:^|\n)\s*(?:import|export)\s[^;]*?\sfrom\s+'([^']+)'|import\(\s*'([^']+)'\s*\)/g;
const NODE_ONLY = /\b(?:process|Buffer|__dirname|__filename|require|global)\b(?!['-])/;

async function sourceFiles(directory: URL): Promise<URL[]> {
  const entries = await readdir(directory, { withFileTypes: true });
  const files = await Promise.all(
    entries.map(async (entry) => {
      const url = new URL(entry.isDirectory() ? `${entry.name}/` : entry.name, directory);
      return entry.isDirectory() ? await sourceFiles(url) : [url];
    }),
  );
  return files.flat().filter((url) => url.pathname.endsWith('.ts'));
}

function imports(source: string): string[] {
  return [...source.matchAll(IMPORT)].map((match) => match[1] ?? match[2] ?? '');
}

function withoutComments(source: string): string {
  return source.replaceAll(/\/\*[\s\S]*?\*\//g, '').replaceAll(/(^|\s)\/\/.*$/gm, '');
}

const all = await sourceFiles(new URL('src/', root));
const openapiDirectory = fileURLToPath(new URL('src/openapi/', root));
const rootEntry = all.filter((url) => !fileURLToPath(url).startsWith(openapiDirectory));
const manifest = JSON.parse(
  await readFile(new URL('package.json', root), 'utf8'),
) as PackageManifest;

describe('the root entry runs in a browser', () => {
  it('covers the sources of the root entry', () => {
    expect(rootEntry.length).toBeGreaterThanOrEqual(15);
    expect(all.length - rootEntry.length).toBe(3);
  });

  it('imports nothing but zod and its own modules', async () => {
    for (const file of rootEntry) {
      const source = await readFile(file, 'utf8');
      const specifiers = imports(source);
      for (const specifier of specifiers) {
        const isRelative = specifier.startsWith('./') || specifier.startsWith('../');
        expect(isRelative || specifier === 'zod', `${file.pathname}: ${specifier}`).toBe(true);
        expect(specifier, file.pathname).not.toContain('openapi');
        if (isRelative) {
          expect(specifier, file.pathname).toMatch(/\.js$/);
        }
      }
    }
  });

  it('uses no Node.js global', async () => {
    for (const file of rootEntry) {
      const source = withoutComments(await readFile(file, 'utf8'));
      expect(NODE_ONLY.exec(source)?.[0], file.pathname).toBeUndefined();
    }
  });

  it('keeps Hono out of the mandatory dependencies', () => {
    expect(Object.keys(manifest.dependencies ?? {})).toEqual(['zod']);
    expect(Object.keys(manifest.peerDependencies ?? {}).sort()).toEqual([
      '@hono/zod-openapi',
      'hono',
    ]);
    for (const name of Object.keys(manifest.peerDependencies ?? {})) {
      expect(manifest.peerDependenciesMeta?.[name]?.optional, name).toBe(true);
    }
    expect(manifest.sideEffects).toBe(false);
    expect(Object.keys(manifest.exports)).toEqual(['.', './openapi', './openapi.json']);
  });

  it('detects a Node.js dependency, so that the checks above cannot pass by accident', () => {
    expect(imports("import { readFile } from 'node:fs/promises';\n")).toEqual(['node:fs/promises']);
    expect(imports("export * from './openapi/index.js';\n")).toEqual(['./openapi/index.js']);
    expect(imports("import type { z } from 'zod';\nimport {\n  a,\n} from '../b.js';")).toEqual([
      'zod',
      '../b.js',
    ]);
    expect(NODE_ONLY.test('const value = process.env.NODE_ENV;')).toBe(true);
    expect(NODE_ONLY.test("Buffer.from('a')")).toBe(true);
  });
});
