/**
 * @file The argument checker (`src/tools/validate.ts`) on its own, plus the small helpers whose edge cases matter for
 * security (`network`, `safeNext`).
 */
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { str } from '../src/tools/types.ts';
import { isDate, isDateTime } from '../src/tools/formats.ts';
import { check, nestedRepeat, schemaProblem, type Schema } from '../src/tools/validate.ts';
import { network, safeNext } from '../src/util.ts';

describe('argument checking (validate.ts)', () => {
  const s: Schema = {
    type: 'object',
    properties: {
      n: { type: 'integer', minimum: 1, maximum: 5 },
      x: { type: 'number' },
      kind: { type: 'string', enum: ['a', 'b'] },
      tags: { type: 'array', items: { type: 'string', maxLength: 3 }, maxItems: 2 },
      maybe: { type: ['string', 'null'] },
      free: { type: 'string', format: 'email', pattern: '.*' },
    },
    required: ['n'],
    additionalProperties: false,
  };
  const ok = [
    { n: 1 },
    { n: 5, x: 1.5, kind: 'a', tags: ['abc'], maybe: null },
    { n: 2, x: 3, maybe: 's' },
    { n: 3, free: 'ada@example.com' },
  ];
  for (const v of ok) it(`accepts ${JSON.stringify(v)}`, () => assert.equal(check(v, s), null));

  const bad: [unknown, RegExp][] = [
    [{}, /n is required/],
    [{ n: 1.5 }, /n must be integer, not number/],
    [{ n: 0 }, /at least 1/],
    [{ n: 6 }, /at most 5/],
    [{ n: 1, x: '1' }, /x must be number, not string/],
    [{ n: 1, kind: 'c' }, /one of "a", "b"/],
    [{ n: 1, tags: ['abcd'] }, /tags\[0\] must be at most 3 characters/],
    [{ n: 1, tags: ['a', 'b', 'c'] }, /at most 2 items/],
    [{ n: 1, extra: true }, /extra isn't a known argument/],
    [[], /arguments must be object, not array/],
  ];
  for (const [v, why] of bad) it(`refuses ${JSON.stringify(v)}`, () => assert.match(String(check(v, s)), why));

  it('names an unknown field in a result as a field, not an argument', () => {
    assert.equal(
      check({ extra: 1 }, { type: 'object', additionalProperties: false }, 'result'),
      "result.extra isn't a known field.",
    );
  });

  it('counts characters, not UTF-16 units', () => {
    assert.equal(check('😀😀😀', { type: 'string', maxLength: 3 }), null);
  });
});

describe('argument checking: const, exclusive bounds, pattern and format', () => {
  it('checks const, including objects and arrays', () => {
    assert.equal(check('a', { const: 'a' }), null);
    assert.match(String(check('b', { const: 'a' })), /must be "a"/);
    assert.equal(check({ x: [1, { y: null }] }, { const: { x: [1, { y: null }] } }), null);
    assert.ok(check({ x: [1] }, { const: { x: [1, 2] } }));
    assert.ok(check([1], { const: { 0: 1 } }));
    assert.equal(check(null, { const: null }), null);
  });

  it('checks exclusive bounds', () => {
    assert.equal(check(1, { exclusiveMinimum: 0, exclusiveMaximum: 2 }), null);
    assert.match(String(check(0, { exclusiveMinimum: 0 })), /more than 0/);
    assert.match(String(check(2, { exclusiveMaximum: 2 })), /less than 2/);
  });

  it('checks pattern in Unicode mode, anywhere unless anchored, without quoting the pattern', () => {
    assert.equal(check('INV-0042', { pattern: '^INV-\\d{4}$' }), null);
    assert.equal(check('x INV-1 y', { pattern: 'INV-\\d' }), null);
    assert.equal(check('😀', { pattern: '^.$' }), null);
    assert.equal(check('INV-42', { pattern: '^INV-\\d{4}$' }), "arguments isn't in the expected form.");
  });

  it('checks the formats it knows as the official SDK does (ajv-formats, full mode), and passes others through', () => {
    const ok: [string, string][] = [
      ['date-time', '2026-12-20T09:30:00Z'],
      ['date-time', '2024-02-29T23:59:59.5-05:30'],
      ['date-time', '2026-12-20t09:30:00z'],
      ['date-time', '2026-12-20 09:30:00Z'],
      ['date-time', '2026-12-20T09:30:00+0530'],
      ['date-time', '2016-12-31T23:59:60Z'],
      ['date', '2024-02-29'],
      ['date', '0050-01-01'],
      ['email', 'ada@example.com'],
      ['uri', 'https://example.com/a?b=c'],
      ['uri', 'note://abc'],
      ['uuid', '123e4567-e89b-12d3-a456-426614174000'],
      ['uuid', 'urn:uuid:123e4567-e89b-12d3-a456-426614174000'],
      ['hostname', 'anything goes'],
    ];
    for (const [format, v] of ok) assert.equal(check(v, { type: 'string', format }), null, `${format} ${v}`);
    const bad: [string, string][] = [
      ['date-time', '2026-02-30T00:00:00Z'],
      ['date-time', '2026-12-20T09:30:00'],
      ['date-time', '2026-12-20T24:00:00Z'],
      ['date-time', '2026-12-20T09:30:60Z'],
      ['date', '2025-02-29'],
      ['date', '2026-1-1'],
      ['email', 'ada at example.com'],
      ['email', 'a..b@c.de'],
      ['email', '.a@b.cd'],
      ['email', 'a@-b.com'],
      ['email', 'ä@b.cd'],
      ['uri', '/relative/path'],
      ['uri', 'not a uri'],
      ['uri', 'https://x.com/a b'],
      ['uri', 'https://x.com/%zz'],
      ['uri', 'http:\\\\x.com'],
      ['uuid', '123e4567e89b12d3a456426614174000'],
    ];
    for (const [format, v] of bad) assert.ok(check(v, { type: 'string', format }), `${format} ${v}`);
    assert.equal(check(5, { format: 'date' }), null, 'formats apply to strings only');
    assert.ok(isDate('2000-02-29') && !isDate('1900-02-29') && isDateTime('1999-12-31T23:59:59+14:00'));
  });

  it('treats an undefined const as absent, as the JSON clients get has none', () => {
    assert.equal(check('anything', { const: undefined }), null);
  });

  it('refuses at startup a schema a client could not compile, wherever it sits', () => {
    assert.equal(schemaProblem({ type: 'string', pattern: '^a+$' }), null);
    assert.equal(schemaProblem({ type: 'string', pattern: '^a+$', maxLength: 10 }, 'inputSchema', true), null);
    // Data, not schemas: a const or an example may hold anything.
    assert.equal(schemaProblem({ const: { pattern: '(' }, examples: [{ pattern: '(' }] }), null);
    const bad: unknown[] = [
      { properties: { id: { pattern: '(' } } },
      { items: { pattern: '[' } },
      { anyOf: [{ pattern: '(' }] },
      { additionalProperties: { pattern: '(' } },
      { $defs: { x: { pattern: '(' } } },
      { not: { pattern: '(' } },
      { patternProperties: { '(': { type: 'string' } } },
      { pattern: 5 },
      { exclusiveMinimum: true },
      { maxLength: '10' },
      { format: 7 },
      { properties: { a: null } },
      { anyOf: { pattern: 'x' } },
    ];
    for (const schema of bad) assert.ok(schemaProblem(schema), JSON.stringify(schema));
    assert.match(
      String(schemaProblem({ properties: { id: { pattern: '(' } } }, 'inputSchema')),
      /inputSchema\.properties\.id\.pattern/,
    );
  });

  it('spots a repeated group that repeats, the usual shape of a slow pattern', () => {
    for (const p of ['(a+)+', '^(\\w+\\s?)*$', '(x*){2,}', '((ab)+c)*', '(?:[a-z]+)+'])
      assert.equal(nestedRepeat(p), true, p);
    for (const p of ['^INV-\\d{4}$', '(ab)+', '(a+)?', '[(]a+[)]+', '\\(a+\\)+', '^[\\w.-]+@[\\w-]+$'])
      assert.equal(nestedRepeat(p), false, p);
    assert.match(
      String(
        schemaProblem(
          { properties: { q: { type: 'string', pattern: '^(\\w+\\s?)*$', maxLength: 50 } } },
          'inputSchema',
          true,
        ),
      ),
      /repeats a group/,
    );
  });

  it('requires a maxLength beside a pattern that runs on what callers send', () => {
    assert.match(
      String(schemaProblem({ properties: { q: { type: 'string', pattern: '^(\\w+\\s?)*$' } } }, 'inputSchema', true)),
      /needs a maxLength/,
    );
    assert.equal(schemaProblem({ properties: { q: { type: 'string', pattern: '^\\w+$' } } }, 'outputSchema'), null);
  });
});

describe('argument checking: own properties only', () => {
  const closed: Schema = { type: 'object', properties: { a: { type: 'string' } }, additionalProperties: false };
  // These names exist on Object.prototype, so a plain lookup used to find a constraint-free "sub-schema" for them.
  for (const key of ['constructor', 'toString', 'hasOwnProperty', '__proto__'])
    it(`treats ${key} as an unknown argument`, () => {
      assert.match(String(check(JSON.parse(`{"${key}": 1}`), closed)), /isn't a known argument/);
    });

  it('does not count an inherited property as a present required argument', () => {
    assert.match(String(check({}, { type: 'object', required: ['toString'] })), /toString is required/);
  });
});

describe('network (rate-limit key)', () => {
  const cases: [string, string][] = [
    ['192.0.2.7', '192.0.2.7'],
    ['2001:db8:1:2:3:4:5:6', '2001:db8:1:2::/64'],
    ['2001:db8::1', '2001:db8:0:0::/64'],
    ['2001:DB8:0001:0002::', '2001:db8:1:2::/64'],
    ['::1', '0:0:0:0::/64'],
    ['::ffff:192.0.2.7', '192.0.2.7'],
  ];
  for (const [ip, want] of cases) it(`${ip} → ${want}`, () => assert.equal(network(ip), want));
});

describe('safeNext (post-sign-in redirect)', () => {
  // Browsers drop tabs and newlines and read \ as /, so each of these would leave the site.
  for (const bad of ['//evil.example', '/\\evil.example', '/\t/evil.example', 'https://evil.example', '', 42])
    it(`refuses ${JSON.stringify(bad)}`, () => assert.equal(safeNext(bad), '/'));
  it('keeps a path on this site', () => assert.equal(safeNext('/oauth/continue?req=1'), '/oauth/continue?req=1'));
});

describe('str (string arguments)', () => {
  it('keeps a title the checker allowed whole, counting code points', () => {
    const title = 'a' + '\u{1F600}'.repeat(119);
    assert.equal(check(title, { type: 'string', maxLength: 120 }), null);
    assert.equal(str(title, 120), title);
  });

  it('cuts by code points, never leaving a lone surrogate', () => {
    const out = str('a' + '\u{1F600}'.repeat(200), 120);
    assert.equal([...out].length, 120);
    assert.ok(!/[\uD800-\uDBFF]$/.test(out));
  });

  it('trims, and turns anything else into an empty string', () => {
    assert.equal(str('  hi  '), 'hi');
    assert.equal(str(42), '');
  });
});
