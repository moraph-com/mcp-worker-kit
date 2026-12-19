/**
 * @file `src/tools/formats.ts` against the real thing: the official SDK validates tool results with ajv-formats in its
 * default "full" mode, and the kit's copy must agree with it on every value, so a result the server lets through is
 * never refused by the client. ajv-formats comes with the SDK (a dev dependency here).
 */
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { describe, it } from 'node:test';
import { FORMATS } from '../src/tools/formats.ts';

type Format = ((s: string) => boolean) | RegExp | { validate: ((s: string) => boolean) | RegExp };
const require = createRequire(import.meta.url);
const sdkDir = require.resolve('@modelcontextprotocol/sdk/package.json');
const { fullFormats } = createRequire(sdkDir)('ajv-formats/dist/formats.js') as { fullFormats: Record<string, Format> };
const ajv = (name: string, s: string) => {
  const f = fullFormats[name]!;
  const v = typeof f === 'object' && !(f instanceof RegExp) ? f.validate : f;
  return v instanceof RegExp ? v.test(s) : v(s);
};

const SAMPLES = [
  '',
  ' ',
  'x',
  '2026-12-20',
  '2024-02-29',
  '2025-02-29',
  '0050-01-01',
  '9999-12-31',
  '2026-13-01',
  '2026-00-10',
  '2026-1-1',
  '2026-12-20T09:30:00Z',
  '2026-12-20t09:30:00z',
  '2026-12-20 09:30:00Z',
  '2026-12-20T09:30:00',
  '2026-12-20T09:30:00+05:30',
  '2026-12-20T09:30:00+0530',
  '2026-12-20T09:30:00+05',
  '2026-12-20T09:30:00.123456Z',
  '2016-12-31T23:59:60Z',
  '2016-12-31T23:59:61Z',
  '2026-12-20T23:59:60+01:00',
  '2026-12-20T24:00:00Z',
  '2026-02-30T00:00:00Z',
  '2026-12-20T09:60:00Z',
  '2026-12-20T09:30:00+24:00',
  '2026-12-20TT09:30:00Z',
  'ada@example.com',
  'a.b+c@sub.example.co',
  'a..b@c.de',
  '.a@b.cd',
  'a@b.c.',
  'a@-b.com',
  'ä@b.cd',
  'a"b@c.de',
  'a@[1.2.3.4]',
  'a(b)@c.de',
  'a@b',
  'ada at example.com',
  '@example.com',
  'ada@',
  'https://example.com/a?b=c#d',
  'note://abc',
  'urn:isbn:0451450523',
  'mailto:ada@example.com',
  'a:',
  'http:\\\\x.com',
  'https://x.com/a b',
  'https://例子.com/',
  'https://x.com/%zz',
  'https://x.com/%20',
  'https://[::1]:8080/',
  '/relative',
  'relative/path',
  '#frag',
  '//example.com',
  'https://x.com/<>',
  '123e4567-e89b-12d3-a456-426614174000',
  'urn:uuid:123e4567-e89b-12d3-a456-426614174000',
  '123E4567-E89B-12D3-A456-426614174000',
  '123e4567e89b12d3a456426614174000',
  '123e4567-e89b-12d3-a456-42661417400',
];

describe('formats agree with ajv-formats (full mode), as the SDK client checks them', () => {
  for (const name of Object.keys(FORMATS))
    it(name, () => {
      for (const s of SAMPLES) assert.equal(FORMATS[name]!(s), ajv(name, s), `${name} ${JSON.stringify(s)}`);
    });
});
