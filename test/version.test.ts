/** @file The version the server reports (`SERVER.version` in `src/config.ts`) stays the package version. */
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { SERVER } from '../src/config.ts';

test('the version the server reports is the package version', () => {
  const root = new URL('..', import.meta.url).pathname;
  const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8')) as { version: string };
  assert.equal(SERVER.version, pkg.version);
});
