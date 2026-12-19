/**
 * @file `npm run smoke -- <url>`: checks that a deployed server answers the way an MCP client needs, without signing in.
 *
 * Run it after `wrangler deploy` (or against `npm run dev`). Each check prints ✓ or ✗ with what went wrong, and the
 * exit code is 1 if any failed. It reads only: the home page, the OAuth metadata, the anonymous `/public` endpoint, the
 * 401 that `/mcp` gives without a token, and one sign-in request for a client that can't exist, which makes the server
 * look in its database. Nothing is created, so it is safe against production.
 *
 * Every request has a time limit (`TIMEOUT_MS`) and follows no redirects: a redirect is reported, so a sign-in page or
 * another site at the address can't pass for the server.
 *
 * `smoke()` is exported so the tests can run the same checks against the Worker in memory (`test/smoke.test.ts`).
 */
import { realpathSync } from 'node:fs';
import nodeProcess from 'node:process';
import { pathToFileURL } from 'node:url';

/**
 * The few parts of Node's `process` this script uses. The project's types mix Cloudflare's and Node's, and under that
 * mix ESLint sees `process` as untyped, so the script names what it needs.
 */
const proc = nodeProcess as unknown as {
  argv: string[];
  exitCode?: number;
  stdout: { write(text: string): unknown };
  stderr: { write(text: string): unknown };
};

/** One check's outcome. `detail` says what was wrong, or what was found. */
export interface Check {
  name: string;
  ok: boolean;
  detail: string;
}

/** "1 prompt", "2 prompts". */
const count = (n: number, noun: string) => `${n} ${noun}${n === 1 ? '' : 's'}`;

/** How long each request may take before the check gives up on it. */
export const TIMEOUT_MS = 15_000;

type Fetch = (url: string, init?: RequestInit) => Promise<Response>;

/**
 * Runs every check against the server at `base`.
 *
 * @param base - The server's origin, such as `https://mcp-worker-kit.example.workers.dev`. A path is ignored.
 * @param doFetch - The `fetch` to use; the tests pass one that calls the Worker directly.
 */
export async function smoke(base: string, doFetch: Fetch = fetch): Promise<Check[]> {
  const origin = new URL(base).origin;
  const checks: Check[] = [];
  // Every request: a time limit, and no redirects followed (a 3xx is reported as what it is).
  const call = async (url: string, init: RequestInit = {}) => {
    const res = await doFetch(url, { ...init, redirect: 'manual', signal: AbortSignal.timeout(TIMEOUT_MS) });
    if (res.status >= 300 && res.status < 400)
      throw new Error(`${new URL(url).pathname} redirected to ${res.headers.get('location') ?? '(no location)'}`);
    return res;
  };
  const check = async (name: string, run: () => Promise<string>) => {
    try {
      checks.push({ name, ok: true, detail: await run() });
    } catch (e) {
      checks.push({ name, ok: false, detail: reason(e) });
    }
  };
  // fetch rejects with a bare "fetch failed"; its cause says why (ECONNREFUSED, ENOTFOUND, a certificate problem).
  const reason = (e: unknown) => {
    if (!(e instanceof Error)) return String(e);
    if (e.name === 'TimeoutError') return `no answer within ${TIMEOUT_MS / 1000} seconds`;
    if (e instanceof TypeError && e.message === 'fetch failed') {
      const cause = e.cause as { code?: string; message?: string } | undefined;
      return `couldn't reach ${origin} (${cause?.code ?? cause?.message ?? 'network error'})`;
    }
    return e.message;
  };
  const expect = (cond: unknown, what: string) => {
    if (!cond) throw new Error(what);
  };
  const getJson = async (path: string) => {
    const res = await call(`${origin}${path}`);
    expect(res.status === 200, `${path} answered ${res.status}, not 200`);
    return res.json<Record<string, unknown>>();
  };
  let id = 0;
  const rpc = async (method: string, params: object = {}) => {
    const res = await call(`${origin}/public`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'mcp-protocol-version': '2025-11-25' },
      body: JSON.stringify({ jsonrpc: '2.0', id: ++id, method, params }),
    });
    expect(res.status === 200, `${method} answered ${res.status}, not 200`);
    const body = await res.json<{ result?: Record<string, unknown>; error?: { message: string } }>();
    expect(!body.error, `${method} failed: ${body.error?.message}`);
    return body.result!;
  };

  await check('Home page', async () => {
    const res = await call(`${origin}/`);
    expect(res.status === 200, `answered ${res.status}, not 200`);
    expect((res.headers.get('content-type') ?? '').startsWith('text/html'), 'is not HTML');
    return 'serves the information page';
  });
  await check('Protected resource metadata (RFC 9728)', async () => {
    const m = await getJson('/.well-known/oauth-protected-resource');
    expect(m.resource === `${origin}/mcp`, `resource is ${String(m.resource)}, not ${origin}/mcp`);
    return `resource ${String(m.resource)}`;
  });
  await check('Authorization server metadata (RFC 8414)', async () => {
    const m = await getJson('/.well-known/oauth-authorization-server');
    expect(m.issuer === origin, `issuer is ${String(m.issuer)}, not ${origin}`);
    expect(
      Array.isArray(m.code_challenge_methods_supported) && m.code_challenge_methods_supported.includes('S256'),
      'PKCE S256 is not offered, so MCP clients will refuse to connect',
    );
    return `issuer ${origin}, PKCE S256`;
  });
  let capabilities: Record<string, unknown> = {};
  await check('MCP initialize on /public', async () => {
    const r = await rpc('initialize', {
      protocolVersion: '2025-11-25',
      capabilities: {},
      clientInfo: { name: 'smoke', version: '1' },
    });
    const info = r.serverInfo as { name?: string; version?: string } | undefined;
    capabilities = (r.capabilities as Record<string, unknown>) ?? {};
    return `${info?.name ?? '?'} ${info?.version ?? '?'}, protocol ${String(r.protocolVersion)}, offers ${Object.keys(capabilities).join(', ')}`;
  });
  /** Every item of a list, following nextCursor across pages (MCP pagination), at most 50 pages. */
  const all = async (method: string, key: string): Promise<unknown[]> => {
    const items: unknown[] = [];
    let cursor: unknown;
    for (let page = 0; page < 50; page++) {
      const r = await rpc(method, cursor ? { cursor } : {});
      expect(Array.isArray(r[key]), `${method} returned no list`);
      items.push(...(r[key] as unknown[]));
      cursor = r.nextCursor;
      if (!cursor) return items;
    }
    throw new Error(`${method} still had more pages after 50`);
  };
  await check('Public tools', async () => {
    const tools = (await all('tools/list', 'tools')) as { name: string }[];
    expect(Array.isArray(tools), 'tools/list returned no list');
    return tools.length ? tools.map((t) => t.name).join(', ') : 'none (that can be right: no tool is public)';
  });
  if (capabilities.resources)
    await check('Public resources', async () => {
      const r = await all('resources/list', 'resources');
      const t = await all('resources/templates/list', 'resourceTemplates');
      return `${count(r.length, 'resource')}, ${count(t.length, 'template')}`;
    });
  if (capabilities.prompts)
    await check('Public prompts', async () => count((await all('prompts/list', 'prompts')).length, 'prompt'));
  await check('Database answers', async () => {
    // A well-formed client id that was never registered: the server must look it up in D1 and say it's unknown (400).
    // A missing database binding, a wrong database_id or tables that were never created make that lookup fail (500).
    const res = await call(`${origin}/oauth/authorize?client_id=client_${'0'.repeat(32)}&response_type=code`);
    expect(
      res.status === 400,
      res.status >= 500
        ? `the sign-in lookup failed (${res.status}): check database_id in wrangler.jsonc and run npm run db:migrate`
        : `answered ${res.status}, not 400`,
    );
    await res.body?.cancel();
    return 'the sign-in lookup reads the database';
  });
  await check('/mcp asks for sign-in', async () => {
    const res = await call(`${origin}/mcp`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' }),
    });
    expect(res.status === 401, `answered ${res.status}, not 401`);
    const challenge = res.headers.get('www-authenticate') ?? '';
    expect(
      challenge.includes(`resource_metadata="${origin}/.well-known/oauth-protected-resource"`),
      'WWW-Authenticate does not point at the protected resource metadata, so clients cannot find the sign-in',
    );
    return '401 with WWW-Authenticate pointing at the metadata';
  });
  return checks;
}

/** The command line: `node scripts/smoke.ts <url>`. */
async function main(argv: string[]): Promise<number> {
  const base = argv[0];
  if (!base || !/^https?:\/\//.test(base)) {
    proc.stderr.write('Usage: npm run smoke -- <server URL, e.g. https://mcp-worker-kit.example.workers.dev>\n');
    return 2;
  }
  const checks = await smoke(base);
  for (const c of checks) proc.stdout.write(`${c.ok ? '✓' : '✗'} ${c.name}: ${c.detail}\n`);
  const failed = checks.filter((c) => !c.ok).length;
  proc.stdout.write(`\n${checks.length - failed} passed, ${failed} failed\n`);
  return failed ? 1 : 0;
}

// Run as a command, not when imported by the tests. Compared as resolved file URLs, so a symlinked checkout, a path with
// spaces or a Windows path still runs (a mismatch here would print nothing and exit 0).
const entry = proc.argv[1] ? pathToFileURL(realpathSync(proc.argv[1])).href : '';
if (import.meta.url === entry) proc.exitCode = await main(proc.argv.slice(2));
