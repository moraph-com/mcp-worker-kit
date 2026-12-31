/**
 * @file mcp-worker-kit: a remote MCP server on Cloudflare Workers. AI assistants (Claude, ChatGPT, Cursor and others)
 * work from your data as the person using them, and only as far as that person may go.
 *
 * This file is the Worker's entry point. It routes requests and applies the checks every route shares (CORS
 * preflight, the optional rate limiter, the MCP `Origin` check). The work itself happens elsewhere:
 *
 * | Route                              | Who may call                         | Handled in    |
 * | ---------------------------------- | ------------------------------------ | ------------- |
 * | `POST /public`                     | anyone                               | `mcp.ts`      |
 * | `POST /mcp`                        | OAuth bearer token                   | `mcp.ts`      |
 * | `/.well-known/oauth-*`, `/oauth/*` | anyone (it's how you sign in)        | `oauth.ts`    |
 * | `/dev/login`, `/dev/logout`        | localhost only                       | `identity.ts` |
 * | `GET /`                            | anyone: what this is, how to connect | `infoPage`    |
 * | cron (daily)                       | Cloudflare                           | `oauth.daily` |
 */
import type { Env } from './env.ts';
import { providerFor } from './identity.ts';
import { originAllowed, rpc } from './mcp.ts';
import * as oauth from './oauth.ts';
import { PROMPTS } from './prompts/index.ts';
import { RESOURCE_TEMPLATES, RESOURCES } from './resources/index.ts';
import { TOOLS } from './tools/index.ts';
import { SERVER } from './config.ts';
import { CORS, esc, json, network, page, table } from './util.ts';

/** Routes that take no credentials, so the optional rate limiter applies to them. */
const ANONYMOUS = new Set([
  '/public',
  '/oauth/register',
  '/oauth/authorize',
  '/oauth/token',
  '/oauth/revoke',
  '/oidc/login',
  '/oidc/callback',
  '/oidc/logout',
]);

/**
 * Asks the optional Workers Rate Limiting binding whether `key` may make another request. Without the binding, this
 * always says yes. The D1-backed limits on registration and authorization (`oauth.ts`) apply either way.
 *
 * Two kinds of key share the binding's limit:
 * - An anonymous request is keyed by its network (an IPv4 address or an IPv6 /64), for the reason given at
 *   `util.network`.
 * - A signed-in `/mcp` request is keyed by its connection (`grant:<id>`), after authentication. Hosted assistants send
 *   many people's requests from one network, so a network key would let one busy connection slow everyone down, and
 *   completions (`completion/complete`) arrive on every keystroke.
 */
async function withinRateLimit(env: Env, key: string): Promise<boolean> {
  if (!env.RATE_LIMITER) return true;
  return (await env.RATE_LIMITER.limit({ key })).success;
}
const networkOf = (request: Request) => network(request.headers.get('cf-connecting-ip') || 'unknown');

const OAUTH_JSON = new Set(['/oauth/token', '/oauth/register', '/oauth/revoke']);
/**
 * An error answered in the route's own format, so whoever made the request can read it: a JSON-RPC error with CORS on
 * /mcp and /public, OAuth's error JSON (RFC 6749 §5.2) on the token, register and revoke endpoints, and an HTML page
 * on the routes a person's browser opens (sign-in and consent).
 */
async function inRouteFormat(
  p: string,
  status: number,
  e: { rpcCode: number; oauth: string; title: string; message: string },
): Promise<Response> {
  if (p === '/mcp' || p === '/public')
    return json({ jsonrpc: '2.0', id: null, error: { code: e.rpcCode, message: e.message } }, status);
  // json() already sends cache-control: no-store.
  if (OAUTH_JSON.has(p)) return json({ error: e.oauth, error_description: e.message }, status);
  if (p.startsWith('/oauth/') || p.startsWith('/oidc/') || p.startsWith('/dev/'))
    return page(e.title, `<h1>${esc(e.title)}</h1><p>${esc(e.message)}</p>`, status);
  return json({ error: e.message }, status);
}

/**
 * The 429 for a request the rate limiter refused, in the route's own format. It used to be OAuth's error JSON on
 * every route: a person signing in got a page of raw JSON in their browser, and an MCP client got a body that isn't
 * JSON-RPC.
 */
const rateLimited = (p: string) =>
  inRouteFormat(p, 429, {
    rpcCode: -32000,
    oauth: 'rate_limited',
    title: 'Too many requests',
    message: 'Too many requests. Try again in a minute.',
  }).then((r) => {
    r.headers.set('retry-after', '60');
    return r;
  });

/** The answer to a request whose handling threw: in the route's own format, never with the exception's text. */
const failure = (p: string): Promise<Response> =>
  inRouteFormat(p, 500, {
    rpcCode: -32603,
    oauth: 'server_error',
    title: 'Something went wrong',
    message: 'Something went wrong. Try again shortly.',
  });

/** The Worker: `fetch` for HTTP requests, `scheduled` for the daily cron. */
export default {
  /**
   * Any error thrown while a request is handled (a database call, the rate limiter, a custom tool's access rule, a
   * client hanging up mid-body) is logged as one JSON line and answered in the route's own format: a JSON-RPC error with
   * CORS on /mcp and /public, OAuth's `server_error` JSON on the token, register and revoke endpoints, and an error page
   * on the HTML routes. Without this, Cloudflare answered with its own HTML error page, with no CORS headers.
   */
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    try {
      return await route(request, env, ctx);
    } catch (err) {
      const path = new URL(request.url).pathname;
      console.error(
        JSON.stringify({
          msg: 'unhandled error',
          method: request.method,
          path,
          err: err instanceof Error ? (err.stack ?? err.message) : String(err),
        }),
      );
      return failure(path);
    }
  },

  /**
   * The daily clean-up (`triggers.crons` in wrangler.jsonc). This awaits `daily()` rather than handing it to
   * `waitUntil`, so a failure marks the cron run as failed in the dashboard instead of disappearing.
   */
  async scheduled(_controller: ScheduledController, env: Env): Promise<void> {
    await oauth.daily(env);
  },
} satisfies ExportedHandler<Env>;

/** Every route: what `fetch` runs inside its error handler. */
async function route(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
  const url = new URL(request.url);
  const p = url.pathname;
  const idp = providerFor(env);
  // CORS preflight for every path, answered before anything else. Preflights carry no credentials and change
  // nothing, so answering them early is safe.
  if (request.method === 'OPTIONS')
    return new Response(null, { status: 204, headers: { ...CORS, 'access-control-max-age': '86400' } });
  if (ANONYMOUS.has(p) && !(await withinRateLimit(env, networkOf(request)))) return rateLimited(p);

  if (p === '/robots.txt')
    return new Response('User-agent: *\nAllow: /$\nDisallow: /\n', {
      headers: { 'content-type': 'text/plain; charset=utf-8' },
    });
  // `/.well-known/oauth-protected-resource/mcp` is RFC 9728 §3.1's path-inserted location for the /mcp resource.
  // The issuer here has no path, so RFC 8414 only needs the plain authorization-server URL. Some clients derive a
  // /mcp form from the MCP URL anyway, so that answers too.
  if (p === '/.well-known/oauth-protected-resource' || p === '/.well-known/oauth-protected-resource/mcp')
    return oauth.protectedResource(url);
  if (p === '/.well-known/oauth-authorization-server' || p === '/.well-known/oauth-authorization-server/mcp')
    return oauth.authServer(url);
  if (p === '/oauth/register') return oauth.register(request, env);
  if (p === '/oauth/authorize') return oauth.authorize(request, env, url);
  if (p === '/oauth/continue') return oauth.continueAuth(request, env, url, idp);
  if (p === oauth.CONNECTIONS_PATH) return oauth.connectionsPage(request, env, url, idp);
  if (p === '/oauth/token') return oauth.token(request, env, idp);
  if (p === '/oauth/revoke') return oauth.revoke(request, env);
  const own = idp.routes && (await idp.routes(request, env, url));
  if (own) return own;

  if (p === '/public' || p === '/mcp') {
    // Checked before authentication, so a page on a disallowed origin learns nothing, not even whether a token is good.
    if (!originAllowed(request, env, url))
      return json({ jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Origin not allowed.' } }, 403);
    // Non-POST methods get their 405 from rpc() without needing a token: there is nothing to protect in "no".
    if (p === '/public' || request.method !== 'POST') return rpc(request, env, ctx, url, null);
    const auth = await oauth.authenticate(request, env, idp, url, ctx);
    if ('error' in auth)
      return auth.error === 'missing'
        ? oauth.unauthorized(url, 'Sign in to connect.')
        : oauth.unauthorized(url, 'Your connection has expired or was revoked. Connect again.', true);
    if (!(await withinRateLimit(env, `grant:${auth.grant.id}`))) return rateLimited(p);
    return rpc(request, env, ctx, url, auth);
  }
  if (p === '/' && request.method === 'GET') return infoPage(url);
  return json({ error: 'Not found. MCP endpoints: /mcp (sign in) and /public.' }, 404);
}

/**
 * `GET /`: what this server is, how to connect, and which tools, resources and prompts exist.
 *
 * Every tool is listed, including those only some accounts can use. That's deliberate: knowing a tool exists gives
 * nobody access to it (`toolsFor` decides), and people deserve to know what an assistant connected here could do.
 */
function infoPage(url: URL): Promise<Response> {
  const o = url.origin;
  const who = (t: { access: (typeof TOOLS)[number]['access'] }) =>
    t.access === 'public' ? 'Anyone' : t.access === 'signed_in' ? 'Signed in' : 'Some accounts';
  const prompts = PROMPTS.map(
    (p) => `<tr><td><code>${esc(p.name)}</code></td><td>${esc(who(p))}</td><td>${esc(p.description)}</td></tr>`,
  ).join('');
  const resources = [
    ...RESOURCES.map((r) => ({ ...r, address: r.uri })),
    ...RESOURCE_TEMPLATES.map((t) => ({ ...t, address: t.uriTemplate })),
  ]
    .map((r) => `<tr><td><code>${esc(r.address)}</code></td><td>${esc(who(r))}</td><td>${esc(r.description)}</td></tr>`)
    .join('');
  const rows = TOOLS.map(
    (t) =>
      `<tr><td><code>${esc(t.name)}</code></td><td>${esc(who(t))}${t.write ? ', with actions allowed' : ''}</td><td>${esc(t.description)}</td></tr>`,
  ).join('');
  return page(
    SERVER.title,
    `<h1>${esc(SERVER.title)}</h1>
<p>A <a href="https://modelcontextprotocol.io">Model Context Protocol</a> server. Connect Claude, ChatGPT, Cursor or any assistant that supports remote MCP servers.</p>
<h2>Connect</h2>
<p><strong>Signed in:</strong> add a remote MCP server (custom connector) with the address <code>${esc(o)}/mcp</code>. Your assistant opens a sign-in page and you choose what it may do. Claude Code: <code>claude mcp add --transport http ${esc(SERVER.name)} ${esc(o)}/mcp</code></p>
<p><strong>Public tools only:</strong> <code>${esc(o)}/public</code></p>
<h2>Tools</h2>${table('Tools', '<th>Tool</th><th>Who</th><th>What</th>', rows)}
${resources ? `<h2>Resources</h2><p>Information your assistant can read by its address.</p>${table('Resources', '<th>Address</th><th>Who</th><th>What</th>', resources)}\n` : ''}${prompts ? `<h2>Prompts</h2><p>Ready-made requests you can pick in your assistant.</p>${table('Prompts', '<th>Prompt</th><th>Who</th><th>What</th>', prompts)}\n` : ''}<h2>Safety</h2><ul><li>Sign-in uses your existing account. Nothing here asks for a password.</li>
<li>Assistants read, and, only if you allow it, take everyday actions. Approvals, access changes and payments stay on the service’s own site.</li>
<li>Every tool call is recorded (never its contents). End a connection at any time from your assistant, or on <a href="${oauth.CONNECTIONS_PATH}">your connections page</a>.</li></ul>`,
  ).then((r) => {
    // The page is the same for everyone, so unlike the other HTML pages it may be cached.
    r.headers.set('cache-control', 'public, max-age=600');
    return r;
  });
}
