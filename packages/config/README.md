# @authbase/config

Shared TypeScript, ESLint, Prettier and Vitest configuration. Every preset is consumed in one line.

## Setup in a workspace package

`package.json`:

```json
{
  "type": "module",
  "scripts": {
    "build": "tsc -p tsconfig.build.json",
    "dev": "tsc -p tsconfig.build.json --watch",
    "typecheck": "tsc --noEmit",
    "lint": "eslint .",
    "test": "vitest run"
  },
  "devDependencies": {
    "@authbase/config": "workspace:*",
    "@types/node": "catalog:",
    "eslint": "catalog:",
    "typescript": "catalog:",
    "vitest": "catalog:"
  }
}
```

Tool versions come from the `catalog` in the root `pnpm-workspace.yaml`. Turborepo runs the `build`,
`dev`, `lint`, `typecheck` and `test` scripts that a package defines; omit the ones that do not
apply.

## TypeScript

| Preset                                              | Use for                                                      |
| :-------------------------------------------------- | :----------------------------------------------------------- |
| `@authbase/config/tsconfig/base.json`               | Strict base (`strict`, `noUncheckedIndexedAccess`, NodeNext) |
| `@authbase/config/tsconfig/node-library.json`       | Node.js 22 packages and services: editor, `tsc --noEmit`     |
| `@authbase/config/tsconfig/node-library.build.json` | Same, emitting `src/` to `dist/` without test files          |
| `@authbase/config/tsconfig/nextjs.json`             | Next.js App Router applications                              |

```jsonc
// tsconfig.json
{ "extends": "@authbase/config/tsconfig/node-library.json" }
```

```jsonc
// tsconfig.build.json
{ "extends": "@authbase/config/tsconfig/node-library.build.json" }
```

```jsonc
// tsconfig.json of a Next.js application
{ "extends": "@authbase/config/tsconfig/nextjs.json" }
```

The presets resolve `src/`, `test/`, `*.config.ts` and `dist/` relative to the consuming package.
Node presets use NodeNext resolution: relative imports need the `.js` extension, and type-only
imports need `import type`.

## ESLint

```js
// eslint.config.js
export { default } from '@authbase/config/eslint';
```

To add package-specific rules or plugins:

```js
import base from '@authbase/config/eslint';
import { defineConfig } from 'eslint/config';

export default defineConfig(base, {
  rules: {},
});
```

The preset is type-aware (`typescript-eslint` `strictTypeChecked`): every linted TypeScript file must
be included by the package `tsconfig.json`. It rejects `enum` declarations.

## Prettier

Formatting runs once from the repository root (`pnpm format`) with `@authbase/config/prettier`.
Packages need no Prettier configuration.

## Vitest

```ts
// vitest.config.ts
export { default } from '@authbase/config/vitest';
```

To override settings:

```ts
import base from '@authbase/config/vitest';
import { defineConfig, mergeConfig } from 'vitest/config';

export default mergeConfig(base, defineConfig({ test: { environment: 'jsdom' } }));
```

Tests are picked up from `src/**/*.test.{ts,tsx}` and `test/**/*.test.{ts,tsx}`.
