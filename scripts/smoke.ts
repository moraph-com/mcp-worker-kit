/**
 * @file `npm run smoke -- <url>`: checks that a deployed server answers the way an MCP client needs, without signing in.
 *
 * Run it after `wrangler deploy` (or against `npm run dev`). Each check prints ✓ or ✗ with what went wrong, and the
 * exit code is 1 if any failed. It reads only: the home page, the OAuth metadata, the anonymous `/public` endpoint and
 * the 401 that `/mcp` gives without a token. Nothing is created, so it is safe against production.
 *
 * `smoke()` is exported so the tests can run the same checks against the Worker in memory (`test/smoke.test.ts`).
 */
import nodeProcess from 'node:process';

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
    const res = await doFetch(`${origin}${path}`);
    expect(res.status === 200, `${path} answered ${res.status}, not 200`);
    return res.json<Record<string, unknown>>();
  };
  let id = 0;
  const rpc = async (method: string, params: object = {}) => {
    const res = await doFetch(`${origin}/public`, {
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
    const res = await doFetch(`${origin}/`);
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
  await check('Public tools', async () => {
    const tools = (await rpc('tools/list')).tools as { name: string }[];
    expect(Array.isArray(tools), 'tools/list returned no list');
    return tools.length ? tools.map((t) => t.name).join(', ') : 'none (that can be right: no tool is public)';
  });
  if (capabilities.resources)
    await check('Public resources', async () => {
      const r = await rpc('resources/list');
      const t = await rpc('resources/templates/list');
      return `${count((r.resources as unknown[]).length, 'resource')}, ${count((t.resourceTemplates as unknown[]).length, 'template')}`;
    });
  if (capabilities.prompts)
    await check('Public prompts', async () =>
      count(((await rpc('prompts/list')).prompts as unknown[]).length, 'prompt'),
    );
  await check('/mcp asks for sign-in', async () => {
    const res = await doFetch(`${origin}/mcp`, {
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

if (import.meta.url === `file://${proc.argv[1]}`) proc.exitCode = await main(proc.argv.slice(2));
