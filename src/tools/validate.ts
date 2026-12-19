/**
 * @file Checks a tool's arguments against its `inputSchema` before the tool runs, so every tool can trust the shape
 * of what it receives, and a tool's result against its `outputSchema`, so clients can trust the shape of what they
 * get.
 *
 * This covers the part of JSON Schema that MCP tools usually need: `type` (object, string, integer, number, boolean,
 * array, null, or a list of them), `properties`, `required`, `additionalProperties: false`, `enum`, `const`,
 * `minLength`/`maxLength` (counted in Unicode code points, as JSON Schema specifies), `pattern`, `format` (`date-time`,
 * `date`, `email`, `uri` and `uuid`), `minimum`/`maximum`, `exclusiveMinimum`/`exclusiveMaximum`, `items` and
 * `minItems`/`maxItems`. Other keywords (`oneOf`, `uniqueItems`, other formats, …) are passed on to clients but **not
 * checked**, so a tool that relies on one must check it in `run`. For the full language, swap in a library such as
 * `@cfworker/json-schema`, which runs on Workers.
 *
 * A `pattern` is the tool author's, not the caller's, but it runs on what the caller sends: keep it simple (no nested
 * repeats such as `(a+)+`) and set a `maxLength` with it.
 *
 * The cost is bounded by the schema, not by the input. The checker only recurses where the schema has a
 * sub-schema, so a deeply nested value can't make it do more work than the schema describes. Strings are only
 * measured when the schema sets a length, and the 64 KB body limit bounds arguments; a result is as large as the tool
 * makes it.
 */

import { FORMATS } from './formats.ts';

/** The JSON Schema subset understood here. Unknown keywords are allowed and ignored. */
export type Schema = {
  type?: string | string[];
  properties?: Record<string, Schema>;
  required?: string[];
  additionalProperties?: boolean;
  enum?: unknown[];
  minLength?: number;
  maxLength?: number;
  minimum?: number;
  maximum?: number;
  exclusiveMinimum?: number;
  exclusiveMaximum?: number;
  /** An ECMAScript regular expression (Unicode mode), matched anywhere in the string unless anchored. */
  pattern?: string;
  /** Checked for `date-time`, `date`, `email`, `uri` and `uuid`; other formats are passed on unchecked. */
  format?: string;
  const?: unknown;
  items?: Schema;
  minItems?: number;
  maxItems?: number;
  description?: string;
  /** Other keywords (format, pattern, default…) are allowed in a schema and passed to clients, but not checked here. */
  [keyword: string]: unknown;
};

/** The JSON Schema type name of a parsed JSON value. Whole numbers count as `integer`, as JSON Schema says. */
const typeOf = (v: unknown) =>
  v === null ? 'null' : Array.isArray(v) ? 'array' : Number.isInteger(v) ? 'integer' : typeof v;
/** `integer` is a subtype of `number`, so a whole number satisfies `type: "number"` too. */
const fits = (v: unknown, type: string) =>
  typeOf(v) === type || (type === 'number' && typeof v === 'number' && Number.isFinite(v));

/** Compiled `pattern`s, so each is built once. */
const patterns = new Map<string, RegExp>();
const regex = (p: string) => {
  let r = patterns.get(p);
  if (!r) patterns.set(p, (r = new RegExp(p, 'u')));
  return r;
};

/** Whether two JSON values are equal, for `const`. */
function same(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (typeof a !== 'object' || typeof b !== 'object' || a === null || b === null) return false;
  if (Array.isArray(a) !== Array.isArray(b)) return false;
  const ka = Object.keys(a);
  const kb = Object.keys(b);
  return (
    ka.length === kb.length &&
    ka.every((k) => Object.hasOwn(b, k) && same((a as Record<string, unknown>)[k], (b as Record<string, unknown>)[k]))
  );
}

/** Keywords whose value is one sub-schema, a list of them, or a map of them, as JSON Schema 2020-12 (and draft 7) has. */
const ONE = [
  'items',
  'additionalProperties',
  'not',
  'if',
  'then',
  'else',
  'contains',
  'propertyNames',
  'additionalItems',
  'unevaluatedItems',
  'unevaluatedProperties',
];
const LIST = ['allOf', 'anyOf', 'oneOf', 'prefixItems'];
const MAP = ['properties', 'patternProperties', '$defs', 'definitions', 'dependentSchemas'];
const NUMBERS = [
  'minimum',
  'maximum',
  'exclusiveMinimum',
  'exclusiveMaximum',
  'minLength',
  'maxLength',
  'minItems',
  'maxItems',
];

/**
 * Whether a pattern repeats a group that itself repeats, such as `(a+)+` or `(\\w+\\s?)*`: the usual shape of a pattern
 * that backtracks exponentially, so 30 characters of a caller's text can take minutes. A heuristic: it catches that
 * shape, not every slow pattern (overlapping alternatives such as `(a|a)*` are another).
 */
export function nestedRepeat(pattern: string): boolean {
  // Escapes and character classes are single atoms here.
  const p = pattern.replace(/\\./g, 'x').replace(/\[[^\]]*\]/g, 'x');
  const groups: boolean[] = []; // for each open group: does it contain a repeat?
  for (let i = 0; i < p.length; i++) {
    const c = p[i];
    const repeat = (ch: string | undefined) => ch === '*' || ch === '+' || ch === '{';
    if (c === '(') groups.push(false);
    else if (c === ')') {
      const inner = groups.pop() ?? false;
      const repeated = repeat(p[i + 1]);
      if (inner && repeated) return true;
      if (groups.length && (inner || repeated)) groups[groups.length - 1] = true;
    } else if (repeat(c) && groups.length) groups[groups.length - 1] = true;
  }
  return false;
}

/**
 * Why a schema can't be used, or null if it can. Checked at startup for every tool's `inputSchema` and `outputSchema`,
 * so a mistake fails the deploy, not a call, and never reaches a client: the official SDK compiles every output schema
 * when it lists tools, and one bad pattern anywhere in one would make the whole tool list fail for that client.
 *
 * Every sub-schema is checked, wherever it sits (`anyOf`, `additionalProperties`, `$defs`, …): each `pattern`, and each
 * `patternProperties` name, must be a valid regular expression; bounds must be numbers; `format` must be a string. With
 * `input` (an `inputSchema`, which runs on what callers send) a `pattern` also needs a `maxLength` beside it, and may
 * not repeat a repeating group ({@link nestedRepeat}), the usual shape of a pattern that backtracks badly.
 */
export function schemaProblem(schema: unknown, path = 'schema', input = false): string | null {
  if (typeof schema === 'boolean') return null;
  if (typeof schema !== 'object' || schema === null || Array.isArray(schema)) return `${path} must be a schema object`;
  const s = schema as Record<string, unknown>;
  const compiles = (p: unknown, where: string) => {
    if (typeof p !== 'string') return `${where} must be a string`;
    try {
      regex(p);
      return null;
    } catch {
      return `${where} isn't a valid regular expression`;
    }
  };
  if (s.pattern !== undefined) {
    const e = compiles(s.pattern, `${path}.pattern`);
    if (e) return e;
    if (input && typeof s.maxLength !== 'number') return `${path}.pattern needs a maxLength beside it`;
    if (input && nestedRepeat(s.pattern as string))
      return `${path}.pattern repeats a group that repeats, which can take minutes on a caller's text`;
  }
  for (const k of NUMBERS)
    if (s[k] !== undefined && (typeof s[k] !== 'number' || !Number.isFinite(s[k])))
      return `${path}.${k} must be a number`;
  if (s.format !== undefined && typeof s.format !== 'string') return `${path}.format must be a string`;
  for (const k of ONE)
    if (s[k] !== undefined) {
      const e = schemaProblem(s[k], `${path}.${k}`, input);
      if (e) return e;
    }
  for (const k of LIST)
    if (s[k] !== undefined) {
      if (!Array.isArray(s[k])) return `${path}.${k} must be a list of schemas`;
      for (const [i, sub] of (s[k] as unknown[]).entries()) {
        const e = schemaProblem(sub, `${path}.${k}[${i}]`, input);
        if (e) return e;
      }
    }
  for (const k of MAP)
    if (s[k] !== undefined) {
      if (typeof s[k] !== 'object' || s[k] === null || Array.isArray(s[k])) return `${path}.${k} must be an object`;
      for (const [name, sub] of Object.entries(s[k])) {
        if (k === 'patternProperties') {
          const e = compiles(name, `${path}.patternProperties name`);
          if (e) return e;
        }
        const e = schemaProblem(sub, `${path}.${k}.${name}`, input);
        if (e) return e;
      }
    }
  return null;
}

/** Names quoted in messages are cut short, so an absurd key can't produce an absurd message. */
const label = (k: string) => (k.length > 64 ? `${k.slice(0, 64)}…` : k);

/**
 * Finds the first way `value` fails `schema`.
 *
 * @param path - How to name `value` in the message. Nested calls extend it, e.g. `arguments.tags[2]`.
 * @returns A message an assistant can act on ("arguments.title is required."), or null if `value` fits. The message
 *   can quote argument names the caller chose, so it goes back to the caller but is never written to the audit log.
 */
export function check(value: unknown, schema: Schema, path = 'arguments'): string | null {
  if (schema.type) {
    const types = Array.isArray(schema.type) ? schema.type : [schema.type];
    if (!types.some((t) => fits(value, t))) return `${path} must be ${types.join(' or ')}, not ${typeOf(value)}.`;
  }
  if (schema.enum && !schema.enum.some((e) => e === value))
    return `${path} must be one of ${schema.enum.map((e) => JSON.stringify(e)).join(', ')}.`;
  // Absent and undefined are the same: an undefined const isn't in the JSON clients get.
  if (schema.const !== undefined && !same(value, schema.const))
    return `${path} must be ${JSON.stringify(schema.const)}.`;
  if (typeof value === 'string') {
    // Code points, not UTF-16 units: "😀" is one character to JSON Schema and to the person typing it. Counted only
    // when a length is set, so a long string in a tool's result costs nothing to check.
    const n = schema.minLength !== undefined || schema.maxLength !== undefined ? [...value].length : 0;
    if (schema.minLength !== undefined && n < schema.minLength)
      return `${path} must be at least ${schema.minLength} characters.`;
    if (schema.maxLength !== undefined && n > schema.maxLength)
      return `${path} must be at most ${schema.maxLength} characters.`;
    if (schema.pattern !== undefined && !regex(schema.pattern).test(value))
      return `${path} isn't in the expected form.`;
    const format =
      typeof schema.format === 'string' && Object.hasOwn(FORMATS, schema.format) ? FORMATS[schema.format] : null;
    if (format && !format(value)) return `${path} must be a valid ${schema.format}.`;
  }
  if (typeof value === 'number') {
    if (schema.minimum !== undefined && value < schema.minimum) return `${path} must be at least ${schema.minimum}.`;
    if (schema.maximum !== undefined && value > schema.maximum) return `${path} must be at most ${schema.maximum}.`;
    if (schema.exclusiveMinimum !== undefined && value <= schema.exclusiveMinimum)
      return `${path} must be more than ${schema.exclusiveMinimum}.`;
    if (schema.exclusiveMaximum !== undefined && value >= schema.exclusiveMaximum)
      return `${path} must be less than ${schema.exclusiveMaximum}.`;
  }
  if (Array.isArray(value)) {
    if (schema.minItems !== undefined && value.length < schema.minItems)
      return `${path} needs at least ${schema.minItems} items.`;
    if (schema.maxItems !== undefined && value.length > schema.maxItems)
      return `${path} can have at most ${schema.maxItems} items.`;
    if (schema.items)
      for (let i = 0; i < value.length; i++) {
        const e = check(value[i], schema.items, `${path}[${i}]`);
        if (e) return e;
      }
  }
  if (typeOf(value) === 'object') {
    const o = value as Record<string, unknown>;
    // Own properties only, on both sides. A plain `obj[k]` lookup would find Object.prototype members, so keys such as
    // "constructor", "toString" or "__proto__" (which JSON.parse creates as an own key) would match an inherited
    // "sub-schema" with no constraints, and slip past additionalProperties: false. An inherited member would also
    // count as a present `required` argument.
    for (const k of schema.required || [])
      if (!Object.hasOwn(o, k) || o[k] === undefined) return `${path}.${label(k)} is required.`;
    for (const [k, v] of Object.entries(o)) {
      const sub = schema.properties && Object.hasOwn(schema.properties, k) ? schema.properties[k] : undefined;
      if (sub) {
        const e = check(v, sub, `${path}.${label(k)}`);
        if (e) return e;
      } else if (schema.additionalProperties === false)
        // Arguments are the caller's to fix; anything else (a tool's result) is a field the schema doesn't list.
        return `${path}.${label(k)} isn't a known ${path.startsWith('arguments') ? 'argument' : 'field'}.`;
    }
  }
  return null;
}
