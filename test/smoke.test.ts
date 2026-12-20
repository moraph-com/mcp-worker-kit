/**
 * @file The deployment smoke check (`scripts/smoke.ts`), run against the Worker in memory: every check passes on a
 * correctly set-up server, and each kind of fault fails a check with a useful message instead of passing quietly.
 */
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import { smoke } from '../scripts/smoke.ts';
import { promptsFor } from '../src/mcp.ts';
import { PROMPTS } from '../src/prompts/index.ts';
import { ORIGIN, setup } from './helpers.ts';

type Kit = ReturnType<typeof setup>;
const via = (k: Kit) => (url: string, init?: RequestInit) => {
  const u = new URL(url);
  return k.call(u.pathname + u.search, init);
};
const failures = async (doFetch: (url: string, init?: RequestInit) => Promise<Response>) =>
  (await smoke(ORIGIN, doFetch)).filter((c) => !c.ok).map((c) => `${c.name}: ${c.detail}`);

describe('smoke check', () => {
  it('counts every item of a list that comes in pages', async () => {
    const extra = Array.from({ length: 250 }, (_, i) => ({
      name: `test_smoke_${i}`,
      title: 'Smoke',
      description: 'For paging.',
      access: 'public' as const,
      get: async () => [],
    }));
    PROMPTS.push(...extra);
    try {
      const checks = await smoke(ORIGIN, via(setup()));
      const prompts = checks.find((c) => c.name === 'Public prompts');
      assert.equal(prompts?.detail, `${promptsFor(null).length} prompts`);
    } finally {
      PROMPTS.splice(PROMPTS.indexOf(extra[0]!), extra.length);
    }
  });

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
        'Database answers',
        '/mcp asks for sign-in',
      ],
    );
    assert.match(checks[3].detail, /^mcp-worker-kit \d+\.\d+\.\d+, protocol 2025-11-25/);
    assert.equal(checks[5].detail, '1 resource, 1 template');
    assert.equal(checks[6].detail, '1 prompt');
  });

  it('fails when the database is missing or has no tables', async () => {
    const k = setup();
    k.env.DB = {
      prepare() {
        throw new Error('D1_ERROR: no such table: oauth_clients');
      },
    } as unknown as D1Database;
    assert.deepEqual(await failures(via(k)), [
      'Database answers: the sign-in lookup failed (500): check database_id in wrangler.jsonc and run npm run db:migrate',
    ]);
  });

  it('reports a failing check and keeps going', async () => {
    const k = setup();
    const broken = async (url: string, init?: RequestInit) =>
      new URL(url).pathname === '/.well-known/oauth-authorization-server'
        ? new Response('{}', { status: 500 })
        : via(k)(url, init);
    assert.deepEqual(await failures(broken), [
      'Authorization server metadata (RFC 8414): /.well-known/oauth-authorization-server answered 500, not 200',
    ]);
  });

  it('reports a redirect instead of following it, so a sign-in page cannot pass for the server', async () => {
    const k = setup();
    const redirecting = async (url: string, init?: RequestInit) => {
      assert.equal(init?.redirect, 'manual');
      return new URL(url).pathname === '/'
        ? new Response(null, { status: 302, headers: { location: 'https://login.example/' } })
        : via(k)(url, init);
    };
    assert.deepEqual(await failures(redirecting), ['Home page: / redirected to https://login.example/']);
  });

  it('gives up on a request that takes too long', async () => {
    const k = setup();
    const slow = async (url: string, init?: RequestInit) => {
      assert.ok(init?.signal, 'every request has a time limit');
      if (new URL(url).pathname === '/') throw new DOMException('timed out', 'TimeoutError');
      return via(k)(url, init);
    };
    assert.deepEqual(await failures(slow), ['Home page: no answer within 15 seconds']);
  });

  it('says which address it could not reach, and why', async () => {
    const down = async () => {
      throw Object.assign(new TypeError('fetch failed'), { cause: { code: 'ECONNREFUSED' } });
    };
    const [home] = await failures(down);
    assert.equal(home, `Home page: couldn't reach ${ORIGIN} (ECONNREFUSED)`);
  });

  it('gives up on a list that never stops sending more pages', async () => {
    const k = setup();
    const endless = async (url: string, init?: RequestInit) => {
      const body = typeof init?.body === 'string' ? (JSON.parse(init.body) as { id?: number; method?: string }) : {};
      if (body.method === 'tools/list')
        return Response.json({ jsonrpc: '2.0', id: body.id, result: { tools: [{ name: 't' }], nextCursor: 'a:t' } });
      return via(k)(url, init);
    };
    assert.ok((await failures(endless)).includes('Public tools: tools/list still had more pages after 50'));
  });

  it('runs as a command through a symlinked folder or a path with spaces', () => {
    const root = new URL('..', import.meta.url).pathname;
    const link = join(mkdtempSync(join(tmpdir(), 'smoke link ')), 'kit');
    symlinkSync(root, link);
    const r = spawnSync(process.execPath, [join(link, 'scripts', 'smoke.ts')], { encoding: 'utf8' });
    // With no URL it must print the usage and exit 2; before the fix it printed nothing and exited 0.
    assert.equal(r.status, 2, r.stdout + r.stderr);
    assert.match(r.stderr, /Usage: npm run smoke/);
  });
});
