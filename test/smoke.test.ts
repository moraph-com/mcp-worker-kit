/**
 * @file The deployment smoke check (`scripts/smoke.ts`), run against the Worker in memory: every check passes on a
 * correctly set-up server, and a check fails with a useful message when something is wrong.
 */
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { smoke } from '../scripts/smoke.ts';
import { ORIGIN, setup } from './helpers.ts';

const via = (k: ReturnType<typeof setup>) => (url: string, init?: RequestInit) => k.call(new URL(url).pathname, init);

describe('smoke check', () => {
  it('passes every check on a working server', async () => {
    const checks = await smoke(ORIGIN, via(setup()));
    assert.deepEqual(
      checks.filter((c) => !c.ok),
      [],
    );
    assert.deepEqual(
      checks.map((c) => c.name),
      [
        'Home page',
        'Protected resource metadata (RFC 9728)',
        'Authorization server metadata (RFC 8414)',
        'MCP initialize on /public',
        'Public tools',
        'Public resources',
        'Public prompts',
        '/mcp asks for sign-in',
      ],
    );
    assert.match(checks[3].detail, /^mcp-worker-kit \d+\.\d+\.\d+, protocol 2025-11-25/);
    assert.equal(checks[5].detail, '1 resource, 1 template');
    assert.equal(checks[6].detail, '1 prompt');
  });

  it('reports a check that fails, and keeps going', async () => {
    const k = setup();
    const broken = async (url: string, init?: RequestInit) =>
      new URL(url).pathname === '/.well-known/oauth-authorization-server'
        ? new Response('{}', { status: 500 })
        : via(k)(url, init);
    const checks = await smoke(ORIGIN, broken);
    const failed = checks.filter((c) => !c.ok);
    assert.equal(failed.length, 1);
    assert.equal(failed[0].name, 'Authorization server metadata (RFC 8414)');
    assert.match(failed[0].detail, /answered 500, not 200/);
    assert.equal(checks.length, 8);
  });
});
