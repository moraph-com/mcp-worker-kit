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

/**
 * Whether `s` is a real RFC 3339 date and time with an offset (`2026-12-20T09:30:00Z`, `…+11:00`), as clients check
 * it. `Date.parse` alone isn't enough: it rolls 30 February over to 2 March and hour 24 over to the next day.
 */
export function isDateTime(s: unknown): boolean {
  const m = typeof s === 'string' && /^(.{10})T(\d{2}):(\d{2}):(\d{2})(\.\d+)?(Z|[+-](\d{2}):(\d{2}))$/.exec(s);
  if (!m || !isDate(m[1])) return false;
  const [h, mi, sec] = m.slice(2, 5).map(Number) as [number, number, number];
  const offsetOk = m[6] === 'Z' || (Number(m[7]) <= 23 && Number(m[8]) <= 59);
  return h <= 23 && mi <= 59 && sec <= 59 && offsetOk;
}

/** Whether `s` is a real calendar date, `YYYY-MM-DD`. */
export function isDate(s: unknown): boolean {
  const m = typeof s === 'string' && /^(\d{4})-(\d{2})-(\d{2})$/.exec(s);
  if (!m) return false;
  const [y, mo, d] = m.slice(1, 4).map(Number) as [number, number, number];
  const date = new Date(Date.UTC(y, mo - 1, d));
  return date.getUTCFullYear() === y && date.getUTCMonth() === mo - 1 && date.getUTCDate() === d;
}

/** The formats checked here. Others are annotations only, as JSON Schema 2020-12 allows. */
const FORMATS: Record<string, (s: string) => boolean> = {
  'date-time': isDateTime,
  date: isDate,
  email: (s) => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(s),
  uri: (s) => /^[a-z][a-z0-9+.-]*:/i.test(s) && URL.canParse(s),
  uuid: (s) => /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(s),
};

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

/**
 * Why a schema can't be used, or null if it can: a `pattern` that isn't a valid regular expression. Checked at
 * startup for every tool's `inputSchema` and `outputSchema`, so a typo fails the deploy, not a call.
 */
export function schemaProblem(schema: Schema, path = ''): string | null {
  if (schema.pattern !== undefined) {
    if (typeof schema.pattern !== 'string') return `${path || 'schema'}: pattern must be a string`;
    try {
      regex(schema.pattern);
    } catch {
      return `${path || 'schema'}: pattern isn't a valid regular expression`;
    }
  }
  for (const [k, sub] of Object.entries(schema.properties ?? {})) {
    const e = schemaProblem(sub, `${path}.${k}`);
    if (e) return e;
  }
  return schema.items ? schemaProblem(schema.items, `${path}[]`) : null;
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
  if ('const' in schema && !same(value, schema.const)) return `${path} must be ${JSON.stringify(schema.const)}.`;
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
    const format = schema.format !== undefined && Object.hasOwn(FORMATS, schema.format) ? FORMATS[schema.format] : null;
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
