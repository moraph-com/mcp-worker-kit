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
const disconnect = (k: Kit, session: string, connection: string, origin: string | null = ORIGIN) =>
  k.call(CONNECTIONS_PATH, {
    ...form({ connection }),
    headers: { 'content-type': 'application/x-www-form-urlencoded', cookie: session, ...(origin ? { origin } : {}) },
  });

describe('connections page', () => {
  it('sends someone who isn’t signed in to sign in, and back here', async () => {
    const res = await setup().call(CONNECTIONS_PATH);
    assert.equal(res.status, 302);
    assert.equal(res.headers.get('location'), `/dev/login?next=${encodeURIComponent(CONNECTIONS_PATH)}`);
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
    const res = await disconnect(k, await devLogin(k, 'Alice'), grantOf(k, 'Alice'));
    assert.equal(res.status, 303);
    assert.equal(res.headers.get('location'), `${CONNECTIONS_PATH}?ended=1`);
    assert.equal((await mcp(k, '/mcp', 'ping', {}, alice.access_token)).status, 401);
    const [g] = k.rows('SELECT revoked_by FROM oauth_grants');
    assert.match(String(g.revoked_by), /^user:dev:alice$/);
  });

  it('refuses a form from another site, and never ends someone else’s connection', async () => {
    const k = setup();
    const bob = await connect(k, { name: 'Bob' });
    await connect(k, { name: 'Alice' });
    const session = await devLogin(k, 'Alice');
    assert.equal((await disconnect(k, session, grantOf(k, 'Alice'), 'https://evil.example')).status, 403);
    assert.equal((await disconnect(k, session, grantOf(k, 'Alice'), null)).status, 403, 'no Origin at all');
    const other = await disconnect(k, session, grantOf(k, 'Bob'));
    assert.equal(other.headers.get('location'), `${CONNECTIONS_PATH}?gone=1`);
    assert.equal((await mcp(k, '/mcp', 'ping', {}, bob.access_token)).status, 200, 'Bob is still connected');
    assert.equal(k.rows('SELECT * FROM oauth_grants WHERE revoked_at IS NOT NULL').length, 0);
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
