/**
 * @file The connections page (`connectionsPage` in `src/oauth.ts`): a signed-in person sees their own live connections
 * and ends any of them; nobody else's are shown or can be ended, and the form only works from the page itself.
 */
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { CONNECTIONS_PATH } from '../src/oauth.ts';
import { ORIGIN, connect, devLogin, form, mcp, setup, type Kit } from './helpers.ts';

const grantOf = (k: Kit, name: string) =>
  k.rows(
    'SELECT g.id FROM oauth_grants g JOIN users u ON u.id = g.user_id WHERE u.name = ? ORDER BY g.created_at',
    name,
  )[0].id as string;
const disconnect = (
  k: Kit,
  session: string,
  connection: string,
  headers: Record<string, string> = { origin: ORIGIN },
) =>
  k.call(CONNECTIONS_PATH, {
    ...form({ connection }),
    headers: { 'content-type': 'application/x-www-form-urlencoded', cookie: session, ...headers },
  });

describe('connections page', () => {
  it('sends someone who isn’t signed in to sign in, and back here', async () => {
    const res = await setup().call(CONNECTIONS_PATH);
    assert.equal(res.status, 302);
    assert.equal(res.headers.get('location'), `/dev/login?next=${encodeURIComponent(CONNECTIONS_PATH)}`);
  });

  it('explains itself when there is no sign-in to send the person to', async () => {
    const none = await setup({}).call(CONNECTIONS_PATH);
    assert.match(await none.text(), /Sign-in isn.t set up on this server/);
    // Under Cloudflare Access the person arrives signed in or not at all: no login page of our own to send them to.
    const access = await setup({ ACCESS_TEAM_DOMAIN: 'team.cloudflareaccess.com', ACCESS_AUD: 'aud' }).call(
      CONNECTIONS_PATH,
    );
    assert.match(await access.text(), /You aren.t signed in/);
  });

  it('answers 503 with Retry-After when sign-in can’t be checked just now', async () => {
    const realFetch = globalThis.fetch;
    globalThis.fetch = (async () => {
      throw new Error('Access is down');
    }) as typeof fetch;
    try {
      const k = setup({ ACCESS_TEAM_DOMAIN: 'team-503.cloudflareaccess.com', ACCESS_AUD: 'aud' });
      const header = btoa(JSON.stringify({ alg: 'RS256', kid: 'k1' })).replace(/=+$/, '');
      const res = await k.call(CONNECTIONS_PATH, { headers: { 'cf-access-jwt-assertion': `${header}.e30.c2ln` } });
      assert.equal(res.status, 503);
      assert.equal(res.headers.get('retry-after'), '60');
      assert.match(await res.text(), /couldn.t be checked just now/);
    } finally {
      globalThis.fetch = realFetch;
    }
  });

  it('lists only the signed-in person’s live connections', async () => {
    const k = setup();
    await connect(k, { name: 'Alice', write: true });
    await connect(k, { name: 'Bob' });
    const html = await (await k.call(CONNECTIONS_PATH, { headers: { cookie: await devLogin(k, 'Alice') } })).text();
    assert.match(html, /Assistants connected to your account/);
    assert.equal((html.match(/name="connection"/g) ?? []).length, 1, 'one connection: Alice’s');
    assert.ok(html.includes(`value="${grantOf(k, 'Alice')}"`));
    assert.ok(!html.includes(grantOf(k, 'Bob')), 'Bob’s connection is not shown');
    assert.match(html, /Read and act/);
  });

  it('ends a connection for real: the assistant’s token stops working', async () => {
    const k = setup();
    const alice = await connect(k, { name: 'Alice' });
    assert.equal((await mcp(k, '/mcp', 'ping', {}, alice.access_token)).status, 200);
    const session = await devLogin(k, 'Alice');
    const res = await disconnect(k, session, grantOf(k, 'Alice'));
    assert.equal(res.status, 200);
    const html = await res.text();
    assert.match(html, /role="status">Disconnected\./);
    assert.doesNotMatch(html, /name="connection"/, 'an ended connection is no longer listed');
    assert.equal((await mcp(k, '/mcp', 'ping', {}, alice.access_token)).status, 401);
    const again = await (await disconnect(k, session, grantOf(k, 'Alice'))).text();
    assert.match(again, /already ended/, 'sending the form again (a reload) finds it ended');
    const [g] = k.rows('SELECT revoked_by FROM oauth_grants');
    assert.match(String(g.revoked_by), /^user:dev:alice$/);
  });

  // WCAG 2.4.2 and 4.1.3: these pages had the title of the page that works ("Your connections", "Sign in"), and a
  // role="status" present on load is not announced, so a screen reader opened every result and error as the plain page.
  it('titles each result and error page by what happened', async () => {
    const titleOf = async (res: Response) => /<title>([^<]*)<\/title>/.exec(await res.text())![1];
    const k = setup();
    await connect(k, { name: 'Alice' });
    const session = await devLogin(k, 'Alice');
    assert.equal(await titleOf(await k.call(CONNECTIONS_PATH, { headers: { cookie: session } })), 'Your connections');
    assert.equal(await titleOf(await disconnect(k, session, grantOf(k, 'Alice'))), 'Disconnected – Your connections');
    assert.equal(await titleOf(await disconnect(k, session, grantOf(k, 'Alice'))), 'Already ended – Your connections');
    assert.equal(await titleOf(await setup({}).call(CONNECTIONS_PATH)), 'Can’t show your connections');
    const signIn = (headers: Record<string, string>, body: string) =>
      k.call('/dev/login?next=/', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded', ...headers },
        body,
      });
    assert.equal(await titleOf(await signIn({ origin: ORIGIN }, 'name=!!!')), 'Can’t sign in');
    assert.equal(await titleOf(await signIn({ origin: 'https://evil.example' }, 'name=A')), 'Can’t sign in');
    assert.equal(await titleOf(await signIn({ origin: ORIGIN }, `name=A&pad=${'x'.repeat(10000)}`)), 'Can’t sign in');
  });

  it('refuses a form from another site, and never ends someone else’s connection', async () => {
    const k = setup();
    const bob = await connect(k, { name: 'Bob' });
    await connect(k, { name: 'Alice' });
    const session = await devLogin(k, 'Alice');
    for (const headers of [
      { origin: 'https://evil.example' },
      { origin: 'null' },
      { 'sec-fetch-site': 'cross-site' },
      {},
    ] as Record<string, string>[]) {
      const refused = await disconnect(k, session, grantOf(k, 'Alice'), headers);
      assert.equal(refused.status, 403, JSON.stringify(headers));
      assert.match(await refused.text(), /Your connections can’t be shown/);
    }
    // A GET never ends anything, whatever its query says.
    await k.call(`${CONNECTIONS_PATH}?connection=${grantOf(k, 'Alice')}`, { headers: { cookie: session } });
    const other = await disconnect(k, session, grantOf(k, 'Bob'));
    assert.match(await other.text(), /already ended/, 'someone else’s looks like one already ended');
    assert.equal((await mcp(k, '/mcp', 'ping', {}, bob.access_token)).status, 200, 'Bob is still connected');
    assert.equal(k.rows('SELECT * FROM oauth_grants WHERE revoked_at IS NOT NULL').length, 0);
  });

  it('escapes assistant names, and refuses a disabled account', async () => {
    const k = setup();
    const { registerClient, pkce, authorizeFlow, exchange } = await import('./helpers.ts');
    const c = await registerClient(k, { client_name: '<img src=x onerror=alert(1)>' });
    const { verifier, challenge } = await pkce();
    const params = await authorizeFlow(k, c.client_id, challenge, { name: 'Alice' });
    assert.equal((await exchange(k, c.client_id, params.get('code')!, verifier)).status, 200);
    const session = await devLogin(k, 'Alice');
    const html = await (await k.call(CONNECTIONS_PATH, { headers: { cookie: session } })).text();
    assert.ok(html.includes('&lt;img src=x onerror=alert(1)&gt;'));
    assert.ok(!html.includes('<img'));
    k.db.sqlite.prepare("UPDATE users SET disabled_at = datetime('now')").run();
    // A disabled account never sees the page: the dev sign-in no longer counts it as signed in (302 to sign in), and a
    // provider that still vouches for it is refused (403).
    const disabled = await k.call(CONNECTIONS_PATH, { headers: { cookie: session } });
    assert.ok([302, 403].includes(disabled.status), String(disabled.status));
    assert.doesNotMatch(await disabled.text(), /name="connection"/);
  });

  it('is linked from the consent screen', async () => {
    const k = setup();
    const { registerClient, pkce, REDIRECT } = await import('./helpers.ts');
    const c = await registerClient(k);
    const { challenge } = await pkce();
    const qs = new URLSearchParams({
      response_type: 'code',
      client_id: c.client_id,
      redirect_uri: REDIRECT,
      code_challenge: challenge,
      code_challenge_method: 'S256',
      resource: `${ORIGIN}/mcp`,
    });
    const a = await k.call(`/oauth/authorize?${qs}`);
    const cookie = `${a.headers.getSetCookie()[0].split(';')[0]}; ${await devLogin(k)}`;
    const html = await (await k.call(a.headers.get('location')!, { headers: { cookie } })).text();
    assert.ok(html.includes(`<a href="${CONNECTIONS_PATH}">your connections page</a>`));
  });
});
