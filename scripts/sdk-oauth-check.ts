/**
 * @file Connects the official MCP TypeScript SDK client to `/mcp` the way an assistant does, through the kit's own
 * OAuth 2.1 server: protected-resource and authorization-server discovery, dynamic client registration, the
 * authorization code flow with PKCE, the consent screen, the token exchange, then signed-in tool calls and a prompt.
 *
 * The browser part (sign-in and consent) is played by {@link browse}, through the development sign-in, so this only
 * works against a server with `DEV_LOGIN=1` on localhost: `npm run test:workerd` starts one that way.
 */
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { UnauthorizedError } from '@modelcontextprotocol/sdk/client/auth.js';
import type { OAuthClientProvider } from '@modelcontextprotocol/sdk/client/auth.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import type { Check } from './smoke.ts';

/** An error's message, or its name and cause when the message is empty (some SDK errors have none). */
const describe = (e: unknown): string => {
  if (!(e instanceof Error)) return String(e);
  const cause = e.cause instanceof Error ? e.cause.message : typeof e.cause === 'string' ? e.cause : '';
  return e.message || [e.name, cause].filter(Boolean).join(': ') || 'failed with no message';
};

/** Never contacted: the browser stand-in reads the code from the redirect instead of following it. */
const REDIRECT = 'http://127.0.0.1:9/callback';

/** An in-memory OAuth client, as an assistant keeps one. `code` is filled in by the browser stand-in. */
function memoryProvider(base: string) {
  const store: { client?: unknown; tokens?: unknown; verifier?: string; code?: string; session?: string } = {};
  const provider: OAuthClientProvider = {
    get redirectUrl() {
      return REDIRECT;
    },
    get clientMetadata() {
      return { client_name: 'SDK sign-in check', redirect_uris: [REDIRECT], token_endpoint_auth_method: 'none' };
    },
    clientInformation: () => store.client as never,
    saveClientInformation: (c) => void (store.client = c),
    tokens: () => store.tokens as never,
    saveTokens: (t) => void (store.tokens = t),
    saveCodeVerifier: (v) => void (store.verifier = v),
    codeVerifier: () => store.verifier ?? '',
    redirectToAuthorization: async (url) => {
      const signedIn = await browse(url, base);
      store.code = signedIn.code;
      store.session = signedIn.session;
    },
  };
  return { provider, store };
}

const cookies = (res: Response) =>
  res.headers
    .getSetCookie()
    .map((c) => c.split(';')[0])
    .filter((c) => !c.endsWith('='));

/** Plays the person's browser: follow the authorization link, sign in (development sign-in), press Allow. */
async function browse(authorizationUrl: URL, base: string): Promise<{ code: string; session: string }> {
  const step = async (url: string, init: RequestInit = {}) => {
    const res = await fetch(new URL(url, base), { ...init, redirect: 'manual' });
    if (res.status >= 400) throw new Error(`${new URL(url, base).pathname} answered ${res.status}`);
    return res;
  };
  const form = (body: Record<string, string>, cookie: string) => ({
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded', origin: base, cookie },
    body: new URLSearchParams(body).toString(),
  });
  const authorize = await step(authorizationUrl.toString());
  const request = cookies(authorize).join('; ');
  const consent = authorize.headers.get('location')!;
  const toLogin = (await step(consent, { headers: { cookie: request } })).headers.get('location')!;
  if (!toLogin.startsWith('/dev/login')) throw new Error(`expected the development sign-in, was sent to ${toLogin}`);
  const session = cookies(await step(toLogin, form({ name: 'SDK Check' }, ''))).join('; ');
  const cookie = `${request}; ${session}`;
  const page = await (await step(consent, { headers: { cookie } })).text();
  if (!page.includes('Allow')) throw new Error('no consent screen');
  const back = new URL(
    (await step(consent, form({ decision: 'approve', write: '1' }, cookie))).headers.get('location')!,
  );
  const code = back.searchParams.get('code');
  if (!code) throw new Error(`no code in the redirect: ${back.search}`);
  return { code, session };
}

export async function sdkOAuthCheck(base: string): Promise<Check[]> {
  const checks: Check[] = [];
  const check = async (name: string, run: () => Promise<string>) => {
    try {
      checks.push({ name: `SDK sign-in: ${name}`, ok: true, detail: await run() });
    } catch (e) {
      checks.push({ name: `SDK sign-in: ${name}`, ok: false, detail: describe(e) });
    }
  };
  const mcp = new URL('/mcp', base);
  const { provider, store } = memoryProvider(base);
  const client = new Client({ name: 'mcp-worker-kit-sdk-oauth-check', version: '1.0.0' });
  await check('discovery, registration, consent and token', async () => {
    const first = new StreamableHTTPClientTransport(mcp, { authProvider: provider });
    try {
      await client.connect(first);
      throw new Error('connected without signing in');
    } catch (e) {
      if (!(e instanceof UnauthorizedError)) throw e;
    }
    if (!store.code) throw new Error('the browser stand-in got no code');
    await first.finishAuth(store.code);
    await client.connect(new StreamableHTTPClientTransport(mcp, { authProvider: provider }));
    const scope = (store.tokens as { scope?: string } | undefined)?.scope;
    return `connected as a registered client, scope "${scope}"`;
  });
  if (!checks[0].ok) return checks;
  try {
    await check('signed-in tools', async () => {
      const tools = (await client.listTools()).tools.map((t) => t.name);
      if (!tools.includes('create_note')) throw new Error(`create_note not offered: ${tools.join(', ')}`);
      const saved = await client.callTool({ name: 'create_note', arguments: { title: 'From the SDK', body: 'Hello' } });
      if (saved.isError) throw new Error('create_note failed');
      return `${tools.length} tools, create_note saved a note`;
    });
    await check('signed-in prompt with an attached note', async () => {
      const r = await client.getPrompt({ name: 'review_my_notes', arguments: {} });
      const attached = r.messages.find((m) => m.content.type === 'resource');
      if (!attached) throw new Error('no note attached');
      return `${r.messages.length} messages, a note attached as a resource`;
    });
    await check('the person ends the connection on the connections page', async () => {
      const page = `${base}/oauth/continue/connections`;
      const cookie = store.session ?? '';
      const html = await (await fetch(page, { headers: { cookie }, redirect: 'manual' })).text();
      const id = /name="connection" value="([0-9a-f]{32})"/.exec(html)?.[1];
      if (!id) throw new Error('the connection is not listed on the connections page');
      const res = await fetch(page, {
        method: 'POST',
        redirect: 'manual',
        headers: { 'content-type': 'application/x-www-form-urlencoded', origin: base, cookie },
        body: new URLSearchParams({ connection: id }).toString(),
      });
      if (!(await res.text()).includes('Disconnected')) throw new Error(`no confirmation (${res.status})`);
      try {
        await client.listTools();
      } catch {
        return 'listed, disconnected, and the SDK client is refused afterwards';
      }
      throw new Error('the SDK client still works after the connection was ended');
    });
  } finally {
    await client.close().catch(() => {});
  }
  return checks;
}
