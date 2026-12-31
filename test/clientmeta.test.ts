/**
 * @file Client ID Metadata Documents (`src/clientmeta.ts`, `resolveClient` in `src/oauth.ts`): a client whose
 * `client_id` is an https URL is described by the document at that URL. Covers the whole connection with such a client,
 * caching, and each refusal: a mismatched redirect URI, a document that names another client_id, an oversized or slow
 * document, a redirect, a shared secret, and URLs that must never be fetched.
 */
import assert from 'node:assert/strict';
import { after, beforeEach, describe, it } from 'node:test';
import { cacheSeconds, okClientIdUrl } from '../src/clientmeta.ts';
import { FETCH_TIMEOUT_MS } from '../src/config.ts';
import { daily } from '../src/oauth.ts';
import { ORIGIN, REDIRECT, authorizeFlow, devLogin, exchange, form, mcp, pkce, setup, type Kit } from './helpers.ts';

const CLIENT = 'https://app.example/oauth/client.json';
const realFetch = globalThis.fetch;

/** What the fake network answers, and what it was asked. */
let answer: (url: string, init?: RequestInit) => Promise<Response> | Response;
let asked: { url: string; init?: RequestInit }[];
const doc = (extra: Record<string, unknown> = {}) => ({
  client_id: CLIENT,
  client_name: 'Example App',
  client_uri: 'https://app.example',
  redirect_uris: [REDIRECT],
  token_endpoint_auth_method: 'none',
  ...extra,
});
const serve = (body: unknown, headers: Record<string, string> = {}, status = 200) =>
  new Response(typeof body === 'string' ? body : JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json', ...headers },
  });

beforeEach(() => {
  asked = [];
  answer = () => serve(doc());
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    asked.push({ url: String(input), init });
    return answer(String(input), init);
  }) as typeof fetch;
});
after(() => {
  globalThis.fetch = realFetch;
});

/** GET /oauth/authorize for `clientId`, returning the response. */
async function authorize(k: Kit, clientId: string, redirectUri = REDIRECT) {
  const { challenge } = await pkce();
  const qs = new URLSearchParams({
    response_type: 'code',
    client_id: clientId,
    redirect_uri: redirectUri,
    code_challenge: challenge,
    code_challenge_method: 'S256',
    resource: `${ORIGIN}/mcp`,
  });
  return k.call(`/oauth/authorize?${qs}`);
}

/** Asserts an authorization request was refused on a page (never redirected), and returns the page's text. */
async function refused(res: Response) {
  assert.equal(res.status, 400);
  assert.equal(res.headers.get('location'), null);
  return res.text();
}

describe('client ID metadata documents', () => {
  it('are advertised in the authorization server metadata', async () => {
    const m = (await (await setup().call('/.well-known/oauth-authorization-server')).json()) as any;
    assert.equal(m.client_id_metadata_document_supported, true);
  });

  it('connect a client by its URL, from consent to a working token', async () => {
    const k = setup();
    const { verifier, challenge } = await pkce();
    const params = await authorizeFlow(k, CLIENT, challenge, { write: true });
    const res = await exchange(k, CLIENT, params.get('code')!, verifier);
    assert.equal(res.status, 200);
    const t = (await res.json()) as { access_token: string; scope: string };
    assert.equal(t.scope, 'read write');
    assert.equal((await mcp(k, '/mcp', 'tools/list', {}, t.access_token)).status, 200);
    assert.equal(asked.length, 1, 'the document is fetched once');
    assert.equal(asked[0].url, CLIENT);
    const [row] = k.rows('SELECT name, secret_hash, uri, metadata_expires_at FROM oauth_clients WHERE id = ?', CLIENT);
    assert.equal(row.name, 'Example App');
    assert.equal(row.secret_hash, null);
    assert.equal(row.uri, 'https://app.example');
    assert.ok(row.metadata_expires_at);
  });

  it('keep an existing connection working after the document is withdrawn, but refuse new ones', async () => {
    const k = setup();
    const { verifier, challenge } = await pkce();
    const params = await authorizeFlow(k, CLIENT, challenge);
    const t = (await (await exchange(k, CLIENT, params.get('code')!, verifier)).json()) as { refresh_token: string };
    // The client takes its document down, and the cached copy has expired.
    answer = () => new Response('gone', { status: 404 });
    k.db.sqlite.prepare("UPDATE oauth_clients SET metadata_expires_at = '2000-01-01 00:00:00'").run();
    // As documented: tokens already issued keep working (refresh only uses the stored row) until the connection ends.
    const refreshed = await k.call(
      '/oauth/token',
      form({ grant_type: 'refresh_token', client_id: CLIENT, refresh_token: t.refresh_token }),
    );
    assert.equal(refreshed.status, 200);
    // A new connection fetches the document again, and is refused.
    await refused(await authorize(k, CLIENT));
  });

  it('show the client_id host on the consent screen', async () => {
    const k = setup();
    const a = await authorize(k, CLIENT);
    assert.equal(a.status, 302);
    const req = a.headers.getSetCookie()[0].split(';')[0];
    const consent = await k.call(a.headers.get('location')!, { headers: { cookie: `${req}; ${await devLogin(k)}` } });
    assert.equal(consent.status, 200);
    const html = await consent.text();
    assert.match(html, /Allow Example App to use your account\?/);
    assert.match(html, /It identifies itself as <strong>app\.example<\/strong>/);
  });

  it('use the cached document until it expires, then fetch it again', async () => {
    const k = setup();
    answer = () => serve(doc(), { 'cache-control': 'max-age=600' });
    assert.equal((await authorize(k, CLIENT)).status, 302);
    assert.equal((await authorize(k, CLIENT)).status, 302);
    assert.equal(asked.length, 1);
    // The client moves to a new redirect URI. Until the cached copy expires, the new one is refused.
    answer = () => serve(doc({ redirect_uris: ['https://app.example/new'] }));
    await refused(await authorize(k, CLIENT, 'https://app.example/new'));
    k.db.sqlite.prepare("UPDATE oauth_clients SET metadata_expires_at = '2000-01-01 00:00:00'").run();
    assert.equal((await authorize(k, CLIENT, 'https://app.example/new')).status, 302);
    assert.equal(asked.length, 2);
    await refused(await authorize(k, CLIENT));
  });

  it('refuse a redirect URI the document does not list', async () => {
    const k = setup();
    const html = await refused(await authorize(k, CLIENT, 'https://evil.example/cb'));
    assert.match(html, /didn’t register/);
  });

  it('refuse a document that names another client_id', async () => {
    answer = () => serve(doc({ client_id: 'https://other.example/client.json' }));
    const html = await refused(await authorize(setup(), CLIENT));
    assert.match(html, /different client_id/);
  });

  it('refuse a document over 5 KB, without reading it all', async () => {
    answer = () => serve(doc({ client_name: 'x'.repeat(6000) }));
    const html = await refused(await authorize(setup(), CLIENT));
    assert.match(html, /larger than 5 KB/);
  });

  it('give up on a slow document at the time limit', async () => {
    answer = (_url, init) => {
      assert.ok(init?.signal, 'the fetch has a time limit');
      // What AbortSignal.timeout(FETCH_TIMEOUT_MS) does when the time runs out, without waiting for it.
      throw new DOMException(`timed out after ${FETCH_TIMEOUT_MS} ms`, 'TimeoutError');
    };
    const html = await refused(await authorize(setup(), CLIENT));
    assert.match(html, /couldn’t be fetched/);
  });

  it('do not follow redirects', async () => {
    answer = (_url, init) => {
      assert.equal(init?.redirect, 'manual');
      return new Response(null, { status: 302, headers: { location: 'https://elsewhere.example/c.json' } });
    };
    const html = await refused(await authorize(setup(), CLIENT));
    assert.match(html, /redirects aren’t followed/);
    assert.doesNotMatch(html, /302/, 'the status an address answered is not shown');
    assert.equal(asked.length, 1);
  });

  it('refuse a document with a shared secret, or a client that authenticates', async () => {
    answer = () => serve(doc({ client_secret: 'hunter2' }));
    assert.match(await refused(await authorize(setup(), CLIENT)), /client secret/);
    answer = () => serve(doc({ token_endpoint_auth_method: 'private_key_jwt' }));
    assert.match(await refused(await authorize(setup(), CLIENT)), /only public clients/);
  });

  it('refuse a document without a client_name', async () => {
    answer = () => serve(doc({ client_name: undefined }));
    assert.match(await refused(await authorize(setup(), CLIENT)), /no client_name/);
  });

  it('refuse a document whose redirect URIs registration would refuse', async () => {
    answer = () => serve(doc({ redirect_uris: ['javascript:alert(1)'] }));
    assert.match(await refused(await authorize(setup(), CLIENT)), /redirect_uris/);
  });

  it('never fetch a plain http, IP address, localhost or path-less client_id', async () => {
    const k = setup();
    for (const id of [
      'http://app.example/client.json',
      'https://127.0.0.1/client.json',
      'https://[::1]/client.json',
      'https://localhost/client.json',
      'https://localhost./client.json',
      'https://app.example./client.json',
      'https://app.example/',
      'https://app.example/a/../client.json',
      'https://user:pw@app.example/client.json',
    ])
      await refused(await authorize(k, id));
    assert.equal(asked.length, 0);
  });

  it('limit fetches per network, failed ones included', async () => {
    const k = setup();
    answer = () => new Response('not here', { status: 404 });
    for (let i = 0; i < 30; i++) await refused(await authorize(k, `https://site${i}.example/client.json`));
    assert.equal(asked.length, 30);
    answer = () => serve(doc());
    assert.match(await refused(await authorize(k, CLIENT)), /Too many new assistants/);
    assert.equal(asked.length, 30, 'no fetch once the limit is reached');
  });

  it('cost nothing once cached, and clean up the fetch log after a day', async () => {
    const k = setup();
    assert.equal((await authorize(k, CLIENT)).status, 302);
    for (let i = 0; i < 40; i++) assert.equal((await authorize(k, CLIENT)).status, 302);
    assert.equal(asked.length, 1);
    k.db.sqlite.prepare("UPDATE client_metadata_fetches SET created_at = '2000-01-01 00:00:00'").run();
    await daily(k.env);
    assert.equal(k.rows('SELECT * FROM client_metadata_fetches').length, 0);
  });
});

describe('client ID metadata documents that can’t be read', () => {
  it('refuses a document that isn’t JSON, or that breaks off while downloading, without saying what it held', async () => {
    const k = setup();
    answer = () => serve('<html>not json</html>');
    assert.match(await refused(await authorize(k, CLIENT)), /isn.t JSON/);
    answer = () =>
      new Response(
        new ReadableStream({
          start(c) {
            c.enqueue(new TextEncoder().encode('{"client_id":'));
            c.error(new Error('connection reset'));
          },
        }),
        { headers: { 'content-type': 'application/json' } },
      );
    const text = await refused(await authorize(k, CLIENT));
    assert.match(text, /couldn.t be fetched/);
    assert.doesNotMatch(text, /connection reset|"client_id":/);
  });
});

describe('okClientIdUrl', () => {
  it('accepts an https URL with a path on a public host', () => {
    assert.ok(okClientIdUrl(CLIENT, 'mcp.example.com'));
    assert.ok(okClientIdUrl('https://app.example:8443/c?v=1', 'mcp.example.com'));
  });
  it('refuses an address that isn’t a URL at all', () => {
    assert.ok(!okClientIdUrl('https://', 'mcp.example.com'));
    assert.ok(!okClientIdUrl('https://exa mple.com/c.json', 'mcp.example.com'));
  });
  it('refuses the server’s own host and single-label hosts', () => {
    assert.ok(!okClientIdUrl('https://mcp.example.com/c.json', 'mcp.example.com'));
    assert.ok(!okClientIdUrl('https://intranet/c.json', 'mcp.example.com'));
    assert.ok(!okClientIdUrl('https://app.example/c.json#x', 'mcp.example.com'));
  });
});

describe('cacheSeconds', () => {
  it('follows max-age within a minute and a day', () => {
    assert.equal(cacheSeconds(null), 3600);
    assert.equal(cacheSeconds('public, max-age=600'), 600);
    assert.equal(cacheSeconds('max-age=5'), 60);
    assert.equal(cacheSeconds('max-age=9999999'), 86400);
    assert.equal(cacheSeconds('no-store'), 60);
  });
});
