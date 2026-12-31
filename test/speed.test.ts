/**
 * @file Speed: how many D1 round trips each route waits for before it answers. In production every round trip is a
 * network call from the Worker to D1, so these counts, not the in-memory timings, are what a person waits for. Each
 * count here is a ceiling a change once brought down (HANDOFF.md, "Speed pass"); a change that adds a round trip to one
 * of these routes fails here and has to say why.
 */
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import type { Env } from '../src/env.ts';
import { userOf, type IdentityProvider } from '../src/identity.ts';
import { sha256 } from '../src/util.ts';
import {
  authorizeFlow,
  connect,
  devLogin,
  form,
  ORIGIN,
  mcp,
  pkce,
  REDIRECT,
  registerClient,
  roundTrips,
  setup,
  toolNames,
  type Kit,
} from './helpers.ts';

const P = '2025-11-25';
const rpc = (method: string, params: unknown, token: string) => ({
  method: 'POST',
  headers: {
    'content-type': 'application/json',
    authorization: `Bearer ${token}`,
    'mcp-protocol-version': P,
  },
  body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
});

/** A live connection for `userId`, written straight into the tables, with its access token. */
async function seedConnection(k: Kit, userId: string, email: string): Promise<string> {
  const raw = 'a'.repeat(64);
  k.db.sqlite.prepare("INSERT INTO users (id, name, email, roles) VALUES (?, ?, ?, '[]')").run(userId, email, email);
  k.db.sqlite
    .prepare("INSERT INTO oauth_clients (id, name, redirect_uris) VALUES ('client_' || ?, 'Test', '[]')")
    .run('0'.repeat(32));
  k.db.sqlite
    .prepare("INSERT INTO oauth_grants (id, client_id, user_id, scopes) VALUES (?, 'client_' || ?, ?, 'read write')")
    .run('g'.repeat(32), '0'.repeat(32), userId);
  k.db.sqlite
    .prepare(
      "INSERT INTO oauth_tokens (token_hash, kind, grant_id, client_id, resource, expires_at) VALUES (?, 'access', ?, 'client_' || ?, 'http://localhost:8787/mcp', datetime('now', '+1 hour'))",
    )
    .run(await sha256(raw), 'g'.repeat(32), '0'.repeat(32));
  return `mcpat_${raw}`;
}

describe('speed: D1 round trips per route', () => {
  it('answers a signed-in /mcp request after one D1 round trip, checking the token and the person together', async () => {
    const k = setup();
    const { access_token } = await connect(k);
    for (const [method, params] of [
      ['tools/list', {}],
      ['prompts/list', {}],
      ['tools/call', { name: 'server_time', arguments: {} }],
    ] as const) {
      const { rounds, res } = await roundTrips(k, '/mcp', rpc(method, params, access_token));
      assert.equal(res.status, 200, method);
      assert.equal(rounds, 1, `${method} waited for ${rounds} D1 round trips`);
    }
  });

  it('does the same under Cloudflare Access, with roles from ADMIN_EMAILS as they are now', async () => {
    const vars = { ACCESS_TEAM_DOMAIN: 'team.example', ACCESS_AUD: 'aud', ADMIN_EMAILS: 'boss@example.com' };
    const k = setup(vars as Partial<Env>);
    const token = await seedConnection(k, 'access:user-1', 'boss@example.com');
    const { rounds, res } = await roundTrips(k, '/mcp', rpc('tools/list', {}, token));
    assert.equal(res.status, 200);
    assert.equal(rounds, 1);
    assert.ok((await toolNames(k, '/mcp', token)).includes('audit_log'), 'admin from ADMIN_EMAILS');
    k.env.ADMIN_EMAILS = '';
    assert.ok(!(await toolNames(k, '/mcp', token)).includes('audit_log'), 'taken off ADMIN_EMAILS: no longer admin');
    k.db.sqlite.prepare("UPDATE users SET disabled_at = datetime('now')").run();
    assert.equal((await mcp(k, '/mcp', 'tools/list', {}, token, P)).status, 401, 'disabled: refused at once');
  });

  it('does the same under OpenID Connect, which checks its allowlist again on every request', async () => {
    const vars = { OIDC_ISSUER: 'https://id.example', OIDC_CLIENT_ID: 'kit', OIDC_ALLOWED_DOMAINS: 'example.com' };
    const k = setup(vars as Partial<Env>);
    const token = await seedConnection(k, 'oidc:12345678:u-1', 'someone@example.com');
    const { rounds, res } = await roundTrips(k, '/mcp', rpc('tools/list', {}, token));
    assert.equal(res.status, 200);
    assert.equal(rounds, 1);
    k.env.OIDC_ALLOWED_DOMAINS = 'other.example';
    assert.equal((await mcp(k, '/mcp', 'tools/list', {}, token, P)).status, 401, 'off the allowlist: refused at once');
  });

  it("still asks a provider's own lookupUser, which may need a call of its own", async () => {
    const asked: string[] = [];
    const idp: IdentityProvider = {
      name: 'custom',
      currentUser: async () => null,
      loginUrl: () => null,
      lookupUser: async (id) => (asked.push(id), { id, name: 'From the directory', roles: ['x'] }),
    };
    const row = { user_id: 'app:1', u_id: 'app:1', u_name: 'From the table', u_email: null, u_roles: '[]' };
    assert.equal((await userOf(row, {} as Env, idp))?.name, 'From the directory');
    assert.deepEqual(asked, ['app:1']);
    assert.equal(await userOf({ ...row, u_id: null }, {} as Env, { ...idp, lookupUser: undefined }), null);
  });

  it('issues tokens for a code after three D1 round trips: client and code together, grant and person together, then the batch', async () => {
    const k = setup();
    const client = await registerClient(k);
    const { verifier, challenge } = await pkce();
    const code = (await authorizeFlow(k, client.client_id, challenge)).get('code')!;
    const body = { grant_type: 'authorization_code', client_id: client.client_id, code, code_verifier: verifier };
    const { rounds, res } = await roundTrips(k, '/oauth/token', form({ ...body, redirect_uri: REDIRECT }));
    assert.equal(res.status, 200, await res.clone().text());
    assert.equal(rounds, 3);
  });

  it('rotates a refresh token after three D1 round trips, and still refuses a disabled person', async () => {
    const k = setup();
    const t = await connect(k);
    const refresh = (token: string) =>
      form({ grant_type: 'refresh_token', client_id: t.clientId, refresh_token: token });
    const { rounds, res } = await roundTrips(k, '/oauth/token', refresh(t.refresh_token));
    assert.equal(res.status, 200, await res.clone().text());
    assert.equal(rounds, 3);
    const next = ((await res.json()) as { refresh_token: string }).refresh_token;
    k.db.sqlite.prepare("UPDATE users SET disabled_at = datetime('now')").run();
    const refused = await k.call('/oauth/token', refresh(next));
    assert.equal(refused.status, 400);
    assert.match(await refused.text(), /can no longer connect/);
  });

  it('refuses an unknown client before looking at the code it sent, though both were read at once', async () => {
    const k = setup();
    const t = await connect(k);
    const res = await k.call(
      '/oauth/token',
      form({ grant_type: 'refresh_token', client_id: `client_${'f'.repeat(32)}`, refresh_token: t.refresh_token }),
    );
    assert.equal(res.status, 401);
    assert.equal(k.rows('SELECT used_at FROM oauth_tokens WHERE used_at IS NOT NULL').length, 0, 'nothing claimed');
  });

  it('shows and answers the consent screen after two and three D1 round trips', async () => {
    const k = setup();
    const client = await registerClient(k);
    const { challenge } = await pkce();
    const qs = new URLSearchParams({
      response_type: 'code',
      client_id: client.client_id,
      redirect_uri: REDIRECT,
      code_challenge: challenge,
      code_challenge_method: 'S256',
      state: 's',
      scope: 'read',
      resource: `${ORIGIN}/mcp`,
    });
    const a = await k.call(`/oauth/authorize?${qs}`);
    const next = a.headers.get('location')!;
    const cookie = `${a.headers.getSetCookie()[0]!.split(';')[0]}; ${await devLogin(k)}`;
    // The request with its client, and the sign-in, together; then the users table's word on the person.
    const shown = await roundTrips(k, next, { headers: { cookie } });
    assert.equal(shown.res.status, 200);
    assert.match(await shown.res.text(), /Allow Test assistant to use your account\?/);
    assert.equal(shown.rounds, 2);
    const answered = await roundTrips(k, next, {
      ...form({ decision: 'approve' }),
      headers: { 'content-type': 'application/x-www-form-urlencoded', origin: ORIGIN, cookie },
    });
    assert.equal(answered.res.status, 302);
    assert.ok(new URL(answered.res.headers.get('location')!).searchParams.get('code'));
    assert.equal(answered.rounds, 3);
  });

  it('on the consent screen, still says an expired request first, even when checking the sign-in fails too', async () => {
    const k = setup();
    const cookie = `__Host-kit_oauthreq=${'1'.repeat(48)}; ${await devLogin(k)}`;
    k.db.failNext(/FROM dev_sessions/);
    const res = await k.call(`/oauth/continue?req=${'0'.repeat(32)}`, { headers: { cookie } });
    assert.equal(res.status, 400);
    assert.match(await res.text(), /expired or was started in another browser/);
  });

  it('shows the connections page after two D1 round trips, and none of it to a disabled person', async () => {
    const k = setup();
    await connect(k);
    const cookie = await devLogin(k);
    const { rounds, res } = await roundTrips(k, '/oauth/continue/connections', { headers: { cookie } });
    assert.equal(res.status, 200);
    assert.match(await res.text(), /Test assistant/);
    assert.equal(rounds, 2);
    k.db.sqlite.prepare("UPDATE users SET disabled_at = datetime('now') WHERE name = 'Alice'").run();
    // The dev sign-in already refuses a disabled person; Access doesn't, so the page's own check is what stops them.
    const after = await k.call('/oauth/continue/connections', { headers: { cookie } });
    assert.doesNotMatch(await after.text(), /Test assistant/);
  });
});
