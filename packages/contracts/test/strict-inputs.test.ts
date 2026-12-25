import { describe, expect, it } from 'vitest';
import type { z } from 'zod';

import { AUDIT_EVENT_METADATA_SCHEMAS, CursorPayloadSchema, endpoints } from '../src/index.js';
import type { EndpointContract, EndpointName } from '../src/index.js';
import { validInputs } from './fixtures.js';

const INPUT_KINDS = ['params', 'query', 'body'] as const;

type Schema = z.core.$ZodType;

/** Schemas nested in a schema, for every Zod construct that can hold an object. */
function children(schema: Schema): Schema[] {
  const def = schema._zod.def as z.core.$ZodTypeDef & {
    shape?: Record<string, Schema>;
    element?: Schema;
    innerType?: Schema;
    options?: Schema[];
    items?: Schema[];
    rest?: Schema | null;
    in?: Schema;
    out?: Schema;
    left?: Schema;
    right?: Schema;
    keyType?: Schema;
    valueType?: Schema;
    getter?: () => Schema;
  };
  return [
    ...Object.values(def.shape ?? {}),
    ...(def.options ?? []),
    ...(def.items ?? []),
    ...[
      def.element,
      def.innerType,
      def.rest,
      def.in,
      def.out,
      def.left,
      def.right,
      def.keyType,
      def.valueType,
      def.getter?.(),
    ].filter((child): child is Schema => child !== undefined && child !== null),
  ];
}

/** Paths of the objects that would accept, keep or silently drop an unknown property. */
function findNonStrictObjects(schema: Schema, path = '$'): string[] {
  const def = schema._zod.def as z.core.$ZodTypeDef & { catchall?: Schema };
  const found: string[] = [];
  if (def.type === 'record') {
    found.push(`${path} (record)`);
  }
  if (def.type === 'object' && def.catchall?._zod.def.type !== 'never') {
    found.push(path);
  }
  children(schema).forEach((child, index) => {
    found.push(...findNonStrictObjects(child, `${path}.${index}`));
  });
  return found;
}

const inputs = (Object.entries(endpoints) as [EndpointName, EndpointContract][]).flatMap(
  ([name, contract]) =>
    INPUT_KINDS.flatMap((kind) => {
      const schema = contract[kind];
      return schema === undefined ? [] : [{ name, kind, schema }];
    }),
);

describe('request schemas reject unknown properties (mass assignment protection)', () => {
  it('covers every endpoint that declares an input', () => {
    expect(inputs.length).toBeGreaterThanOrEqual(25);
    for (const { name, kind } of inputs) {
      expect(validInputs[name][kind], `${name}.${kind} fixture`).toBeDefined();
    }
    for (const [name, fixture] of Object.entries(validInputs)) {
      const contract: EndpointContract = endpoints[name as EndpointName];
      for (const kind of INPUT_KINDS) {
        expect(fixture[kind] === undefined, `${name}.${kind}`).toBe(contract[kind] === undefined);
      }
    }
  });

  it.each(inputs)('$name.$kind is strict at every depth', ({ schema }) => {
    expect(findNonStrictObjects(schema)).toEqual([]);
  });

  it.each(inputs)('$name.$kind accepts its fixture', ({ name, kind, schema }) => {
    expect(schema.safeParse(validInputs[name][kind]).success).toBe(true);
  });

  it.each(inputs)('$name.$kind rejects an unknown property', ({ name, kind, schema }) => {
    const result = schema.safeParse({ ...validInputs[name][kind], unexpected: 'value' });
    expect(result.success).toBe(false);
    expect(result.error?.issues).toEqual([
      expect.objectContaining({ code: 'unrecognized_keys', keys: ['unexpected'], path: [] }),
    ]);
  });

  it.each([
    ['register', { role: 'admin' }],
    ['register', { emailVerified: true }],
    ['updateProfile', { email: 'other@example.com' }],
    ['updateProfile', { role: 'admin' }],
    ['createClient', { clientId: 'chosen-by-caller' }],
    ['createClient', { clientSecret: 'chosen-by-caller' }],
    ['createClient', { requirePkce: false }],
    ['createClient', { status: 'active' }],
    ['updateClient', { clientType: 'public' }],
    ['updateClient', { clientId: 'renamed' }],
    ['updateClient', { requirePkce: false }],
    ['rotateSigningKey', { emergency: true }],
  ] as const)('%s rejects the privileged property %o', (name, extra) => {
    const schema = endpoints[name].body;
    expect(schema.safeParse(validInputs[name].body).success).toBe(true);
    expect(schema.safeParse({ ...validInputs[name].body, ...extra }).success).toBe(false);
  });

  it('keeps the strict mode of the other objects parsed from untrusted input', () => {
    expect(findNonStrictObjects(CursorPayloadSchema)).toEqual([]);
    for (const [event, schema] of Object.entries(AUDIT_EVENT_METADATA_SCHEMAS)) {
      expect(findNonStrictObjects(schema), event).toEqual([]);
    }
  });

  it('detects a non-strict object, so that the checks above cannot pass by accident', async () => {
    const { z: zod } = await import('zod');
    expect(findNonStrictObjects(zod.object({ a: zod.string() }))).toEqual(['$']);
    expect(findNonStrictObjects(zod.looseObject({ a: zod.string() }))).toEqual(['$']);
    expect(
      findNonStrictObjects(
        zod.strictObject({ a: zod.array(zod.object({ b: zod.string() })).optional() }),
      ),
    ).toEqual(['$.0.0.0']);
    expect(
      findNonStrictObjects(zod.strictObject({ a: zod.record(zod.string(), zod.string()) })),
    ).toEqual(['$.0 (record)']);
  });
});
